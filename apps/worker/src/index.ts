import "./telemetry.js";
import { Worker, type Job } from "bullmq";
import { Redis } from "ioredis";
import { env } from "@sentinel/config";
import { prisma } from "@sentinel/database";
import { evaluationJobSchema, intelligenceSyncJobSchema, investigationJobSchema, scannerJobSchema } from "@sentinel/contracts";
import { runIntelligenceSync } from "@sentinel/intelligence";
import { runEvaluation } from "@sentinel/evaluation";
import { createInvestigationGraph, graphConfig, makeInitialGraphState, resumeApprovedInvestigation } from "@sentinel/agents";
import { PostgresSaver } from "@langchain/langgraph-checkpoint-postgres";
import { runAuthorizedScan, markScanFailed } from "@sentinel/scanners";
const queueNames = {
  intelligence: "sentinel-intelligence-sync",
  scans: "sentinel-security-scans",
  investigations: "sentinel-investigations",
  evaluations: "sentinel-evaluations",
} as const;

const workerRedisUrl = new URL(env.REDIS_URL);
const connection = {
  host: workerRedisUrl.hostname,
  port: Number(workerRedisUrl.port || 6379),
  ...(workerRedisUrl.username ? { username: decodeURIComponent(workerRedisUrl.username) } : {}),
  ...(workerRedisUrl.password ? { password: decodeURIComponent(workerRedisUrl.password) } : {}),
  ...(workerRedisUrl.pathname.length > 1 ? { db: Number(workerRedisUrl.pathname.slice(1)) } : {}),
  ...(workerRedisUrl.protocol === "rediss:" ? { tls: {} } : {}),
  maxRetriesPerRequest: null as null,
};
const redis = new Redis(env.REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1, connectTimeout: 1500, retryStrategy: () => null });
const heartbeatKey = "sentinel:worker:heartbeat";
const saver = PostgresSaver.fromConnString(env.DATABASE_URL);
await saver.setup();
const investigationGraph = createInvestigationGraph(saver);

const intelligenceWorker = new Worker(queueNames.intelligence, async (job) => {
  const input = intelligenceSyncJobSchema.parse(job.data);
  await runIntelligenceSync(input);
}, { connection, concurrency: 2 });

const scannerWorker = new Worker(queueNames.scans, async (job: Job) => {
  const input = scannerJobSchema.parse(job.data);
  try {
    await runAuthorizedScan(input);
  } catch (error) {
    const message = error instanceof Error ? error.message : "Scanner job failed";
    await markScanFailed({ workspaceId: input.workspaceId, scanId: input.scanId, message, retrying: job.attemptsMade + 1 < (job.opts.attempts ?? 1) });
    throw error;
  }
}, { connection, concurrency: 1 });

const investigationWorker = new Worker(queueNames.investigations, async (job: Job) => {
  const input = investigationJobSchema.parse(job.data);
  const investigation = await prisma.investigation.findFirst({ where: { id: input.investigationId, workspaceId: input.workspaceId }, include: { asset: true, agentRuns: { orderBy: { createdAt: "desc" }, take: 1 } } });
  if (!investigation || !investigation.asset) throw new Error("Investigation was not found in the requested workspace");
  const run = investigation.agentRuns[0];
  if (!run) throw new Error("Investigation has no agent run record");
  await prisma.agentRun.update({ where: { id: run.id }, data: { status: "RUNNING", startedAt: run.startedAt ?? new Date(), completedAt: null } });
  try {
    const config = graphConfig(investigation.id);
    const result = input.action === "START"
      ? await investigationGraph.invoke(makeInitialGraphState({ workspaceId: input.workspaceId, investigationId: investigation.id, agentRunId: run.id, assetId: investigation.asset.id, scanner: investigation.scanner ?? "SEMGREP", findingId: investigation.findingId, vulnerabilityId: investigation.vulnerabilityId, cveId: investigation.triggerCve }), config)
      : await (async () => {
        const approval = await prisma.approval.findFirst({ where: { workspaceId: input.workspaceId, ticket: { workspaceId: input.workspaceId, finding: { investigations: { some: { id: investigation.id } } } }, status: { in: ["APPROVED", "REJECTED"] } }, orderBy: { decidedAt: "desc" } });
        if (!approval?.decidedBy || !approval.decidedAt) throw new Error("A completed human approval decision was not found");
        return investigationGraph.invoke(resumeApprovedInvestigation(approval.decidedBy, approval.status === "APPROVED" ? "APPROVE" : "REJECT", approval.rejectionReason ?? approval.decisionNote ?? ""), config);
      })();
    const interrupted = Boolean((result as Record<string, unknown>).__interrupt__);
    const status = interrupted ? "AWAITING_APPROVAL" : (result as { stage?: string }).stage === "RESOLVED" ? "COMPLETED" : "REQUIRES_REVIEW";
    await prisma.agentRun.update({ where: { id: run.id }, data: { status, completedAt: interrupted ? null : new Date() } });
    await prisma.investigation.update({ where: { id: investigation.id }, data: { status: interrupted ? "IN_PROGRESS" : status === "COMPLETED" ? "CLOSED" : "REQUIRES_REVIEW", workflowState: interrupted ? "AWAITING_APPROVAL" : (result as { stage?: string }).stage ?? "REQUIRES_REVIEW", lastCheckpointAt: new Date(), summary: (result as { summary?: string }).summary ?? "", errorMessage: null } });
  } catch (error) {
    const message = error instanceof Error ? error.message.slice(0, 1000) : "Investigation workflow failed";
    await prisma.agentRun.update({ where: { id: run.id }, data: { status: "FAILED", completedAt: new Date() } });
    await prisma.investigation.update({ where: { id: investigation.id }, data: { status: "REQUIRES_REVIEW", workflowState: "FAILED", errorMessage: message, lastCheckpointAt: new Date() } });
    await prisma.agentEvent.create({ data: { workspaceId: input.workspaceId, agentRunId: run.id, eventType: "workflow.error", message, source: investigation.source, environmentLabel: investigation.environmentLabel } });
    throw error;
  }
}, { connection, concurrency: 2 });

const evaluationWorker = new Worker(queueNames.evaluations, async (job: Job) => {
  const input = evaluationJobSchema.parse(job.data);
  await runEvaluation(input);
}, { connection, concurrency: 1 });

const workers = [intelligenceWorker, scannerWorker, investigationWorker, evaluationWorker];
for (const worker of workers) {
  worker.on("ready", () => { console.info(`SentinelOps worker ready: ${worker.name}`); });
  worker.on("failed", (job, error) => {
    console.error(`SentinelOps job failed (${worker.name}/${job?.id ?? "unknown"}): ${error.message}`);
    if (!job) return;
    void (async () => {
      if (await job.getState() !== "failed") return;
      const message = `Worker job failed: ${error.message}`.slice(0, 1000);
      if (worker.name === queueNames.intelligence) {
        const input = intelligenceSyncJobSchema.safeParse(job.data);
        if (!input.success) return;
        const sync = await prisma.intelligenceSync.findFirst({ where: { id: input.data.syncId, workspaceId: input.data.workspaceId }, select: { startedAt: true } });
        if (!sync) return;
        const completedAt = new Date();
        await prisma.intelligenceSync.updateMany({ where: { id: input.data.syncId, workspaceId: input.data.workspaceId, status: "RUNNING" }, data: { status: "FAILED", completedAt, durationMs: sync.startedAt ? Math.max(0, completedAt.getTime() - sync.startedAt.getTime()) : null, errorMessage: message, errorDetails: { message } } });
      } else if (worker.name === queueNames.scans) {
        const input = scannerJobSchema.safeParse(job.data);
        if (input.success) await markScanFailed({ workspaceId: input.data.workspaceId, scanId: input.data.scanId, message, retrying: false });
      } else if (worker.name === queueNames.investigations) {
        const input = investigationJobSchema.safeParse(job.data);
        if (!input.success) return;
        const run = await prisma.agentRun.findFirst({ where: { investigationId: input.data.investigationId, workspaceId: input.data.workspaceId }, orderBy: { createdAt: "desc" }, select: { id: true } });
        const investigation = await prisma.investigation.findFirst({ where: { id: input.data.investigationId, workspaceId: input.data.workspaceId }, select: { source: true, environmentLabel: true } });
        if (!run || !investigation) return;
        await prisma.$transaction([
          prisma.agentRun.update({ where: { id: run.id }, data: { status: "FAILED", completedAt: new Date() } }),
          prisma.investigation.update({ where: { id: input.data.investigationId }, data: { status: "REQUIRES_REVIEW", workflowState: "FAILED", errorMessage: message, lastCheckpointAt: new Date() } }),
          prisma.agentEvent.create({ data: { workspaceId: input.data.workspaceId, agentRunId: run.id, eventType: "workflow.error", message, source: investigation.source, environmentLabel: investigation.environmentLabel } }),
        ]);
      } else if (worker.name === queueNames.evaluations) {
        const input = evaluationJobSchema.safeParse(job.data);
        if (input.success) await prisma.evaluationRun.updateMany({ where: { id: input.data.evaluationRunId, workspaceId: input.data.workspaceId }, data: { status: "FAILED", completedAt: new Date() } });
      }
    })().catch((failure: unknown) => console.error("Could not persist terminal worker job failure", failure));
  });
}

await redis.connect();
const heartbeat = async () => { await redis.set(heartbeatKey, new Date().toISOString(), "EX", 15); };
await heartbeat();
const heartbeatTimer = setInterval(() => { void heartbeat().catch((error: unknown) => console.error("Worker heartbeat update failed", error)); }, 5000);
console.info(`SentinelOps worker started with ${workers.length} queues; LLM: ${env.LLM_PROVIDER && env.LLM_API_KEY && env.LLM_MODEL ? "configured" : "configuration required"}.`);

const shutdown = async () => {
  clearInterval(heartbeatTimer);
  await redis.del(heartbeatKey).catch(() => undefined);
  await Promise.all(workers.map((worker) => worker.close()));
  await saver.end();
  redis.disconnect();
  await prisma.$disconnect();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
