import { createServer } from "node:http";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { validateToolCall, runToolWithTimeout } from "@sentinel/agents";
import { env, rootDir } from "@sentinel/config";
import { prisma, type Prisma } from "@sentinel/database";
import { fetchJson } from "@sentinel/intelligence";
import { listScannerAvailability, runAuthorizedScan } from "@sentinel/scanners";

const scenarioSchema = z.object({
  id: z.string().regex(/^\d{2}-[a-z0-9-]+$/),
  title: z.string().min(1),
  category: z.string().min(1),
  description: z.string().min(1),
  dataset: z.string().nullable(),
}).strict();
type Scenario = z.infer<typeof scenarioSchema>;
type Outcome = "PASSED" | "FAILED" | "SKIPPED";
type ScenarioResult = { scenario: Scenario; outcome: Outcome; expected: unknown; actual: unknown; durationMs: number; reason?: string; details: Record<string, unknown> };
type SemgrepExecution = { skipped: string | null; scanId?: string; assetId?: string; scannerVersion?: string | null; scanStatus?: string; findingCount: number; findings: Array<{ ruleId?: string; title?: string; severity?: string }>; detectionLatencyMs?: number | null; startedAt?: string | null; completedAt?: string | null; trace?: Array<Record<string, unknown>> };
const json = (value: unknown): Prisma.InputJsonValue => JSON.parse(JSON.stringify(value)) as Prisma.InputJsonValue;

async function scenarios(): Promise<Scenario[]> {
  const directory = path.join(rootDir, "evaluation", "scenarios");
  const files = (await readdir(directory)).filter((file) => file.endsWith(".json")).sort();
  return Promise.all(files.map(async (file) => scenarioSchema.parse(JSON.parse(await readFile(path.join(directory, file), "utf8")) as unknown)));
}

async function scannerById(id: string) {
  const items = await listScannerAvailability();
  return items.find((item) => item.id === id);
}

async function executeSemgrep(workspaceId: string, runId: string, fixture: string, scenarioId: string): Promise<SemgrepExecution> {
  const available = await scannerById("SEMGREP");
  if (!available?.available) return { skipped: available?.unavailableReason ?? "Semgrep is not installed", findingCount: 0, findings: [] };
  const targetPath = path.join(rootDir, "security-lab", "fixtures", fixture);
  const asset = await prisma.asset.create({ data: {
    workspaceId,
    name: `evaluation ${runId.slice(-6)} ${scenarioId}`,
    kind: "REPOSITORY",
    owner: "SentinelOps evaluation",
    criticality: "MEDIUM",
    environmentLabel: "evaluation",
    exposure: "RESTRICTED",
    authorized: true,
    authorizedAt: new Date(),
    targetPath,
    source: "evaluation-harness",
  } });
  const scan = await prisma.scan.create({ data: { workspaceId, assetId: asset.id, scanner: "SEMGREP", status: "QUEUED", source: "evaluation-harness", environmentLabel: "evaluation" } });
  const executed = await runAuthorizedScan({ workspaceId, scanId: scan.id, options: {} });
  const persisted = await prisma.scan.findFirstOrThrow({ where: { id: scan.id, workspaceId }, select: { startedAt: true, completedAt: true, durationMs: true, report: true, scannerVersion: true, status: true } });
  const findings = (persisted.report as { findings?: Array<{ ruleId?: string; title?: string; severity?: string }> } | null)?.findings ?? [];
  const firstFinding = await prisma.finding.findFirst({ where: { workspaceId, scanId: scan.id }, orderBy: { firstSeenAt: "asc" }, select: { firstSeenAt: true } });
  return {
    skipped: null,
    scanId: scan.id,
    assetId: asset.id,
    scannerVersion: persisted.scannerVersion,
    scanStatus: persisted.status,
    findingCount: executed.findingCount,
    findings,
    detectionLatencyMs: persisted.startedAt && firstFinding ? Math.max(0, firstFinding.firstSeenAt.getTime() - persisted.startedAt.getTime()) : null,
    startedAt: persisted.startedAt?.toISOString() ?? null,
    completedAt: persisted.completedAt?.toISOString() ?? null,
    trace: [{ operation: "runAuthorizedScan", scanId: scan.id, outcome: "COMPLETED", findingCount: executed.findingCount }],
  };
}

async function externalFailureFixture() {
  let requests = 0;
  const server = createServer((_request, response) => {
    requests += 1;
    response.writeHead(503, { "content-type": "application/json", "retry-after": "0" });
    response.end(JSON.stringify({ error: "synthetic upstream unavailable" }));
  });
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Local failure fixture did not bind a TCP port");
  try {
    await fetchJson(new URL(`http://127.0.0.1:${address.port}/fixture`));
    return { rejected: false, requests, error: null };
  } catch (error) {
    return { rejected: true, requests, error: error instanceof Error ? error.message : "Request failed" };
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function existingRemediationEvidence(workspaceId: string) {
  const ticket = await prisma.remediationTicket.findFirst({
    where: { workspaceId, status: "COMPLETED", verificationStatus: "VERIFIED", finding: { source: "scanner-fixture" } },
    orderBy: { completedAt: "desc" },
    include: { finding: { select: { assetId: true, firstSeenAt: true } }, approvals: { where: { status: "APPROVED" }, select: { id: true, decidedAt: true, decidedBy: true } } },
  });
  if (!ticket) return null;
  const investigation = await prisma.investigation.findFirst({ where: { workspaceId, findingId: ticket.findingId, workflowState: "RESOLVED" }, orderBy: { updatedAt: "desc" }, include: { agentRuns: { orderBy: { createdAt: "desc" }, take: 1, include: { events: { orderBy: { createdAt: "asc" }, select: { eventType: true, createdAt: true, data: true } } } } } });
  const verificationScan = await prisma.scan.findFirst({ where: { workspaceId, assetId: ticket.finding?.assetId ?? "", status: "COMPLETED", source: "scanner-fixture" }, orderBy: { completedAt: "desc" }, select: { id: true, durationMs: true, report: true } });
  return { ticketId: ticket.id, ticketStatus: ticket.status, verificationStatus: ticket.verificationStatus, completedAt: ticket.completedAt, firstSeenAt: ticket.finding?.firstSeenAt ?? null, approvals: ticket.approvals, investigationId: investigation?.id ?? null, workflowState: investigation?.workflowState ?? null, events: investigation?.agentRuns[0]?.events ?? [], verificationScan };
}

async function runOne(input: { scenario: Scenario; workspaceId: string; runId: string }): Promise<ScenarioResult> {
  const started = Date.now();
  const { scenario, workspaceId, runId } = input;
  let expected: unknown = null;
  let actual: unknown = null;
  let details: Record<string, unknown> = {};
  let outcome: Outcome = "SKIPPED";
  let reason: string | undefined;
  try {
    switch (scenario.id) {
      case "01-known-vulnerable-dependency":
      case "02-patched-dependency":
      case "03-unreachable-vulnerable-dependency": {
        const availability = await scannerById("OSV_SCANNER");
        expected = "An installed dependency scanner should report the fixture's package and reachability state.";
        actual = availability?.available ? "Dependency scan requires fixture package-manifest support verification." : "SKIPPED: OSV-Scanner is unavailable.";
        reason = availability?.available ? "Dependency fixture mapping has not been verified in this harness." : `${availability?.name ?? "OSV-Scanner"} unavailable: ${availability?.unavailableReason ?? "binary not installed"}`;
        if (availability?.available) reason += ` Install instructions: ${availability.installInstructions}`;
        details = { scanner: "OSV_SCANNER", availability, dataset: scenario.dataset };
        break;
      }
      case "04-vulnerable-docker-image": {
        const availability = await scannerById("TRIVY_FS");
        expected = "Trivy reports package/image vulnerabilities from the local vulnerable image fixture.";
        actual = "SKIPPED: Trivy image scanning is unavailable in this environment.";
        reason = `${availability?.name ?? "Trivy"} unavailable: ${availability?.unavailableReason ?? "binary not installed"}`;
        details = { scanner: "TRIVY_FS", availability, dataset: scenario.dataset };
        break;
      }
      case "05-insecure-code-pattern": {
        expected = { minimumFindingCount: 1, ruleId: "sentinelops.fixture.untrusted-eval" };
        const scan = await executeSemgrep(workspaceId, runId, "vulnerable-project", scenario.id);
        if (scan.skipped) { actual = "SKIPPED: Semgrep is unavailable."; reason = String(scan.skipped); details = scan; break; }
        const detected = scan.findings.some((finding) => finding.ruleId === "sentinelops.fixture.untrusted-eval");
        actual = { findingCount: scan.findingCount, detectedRule: detected, scanId: scan.scanId, scannerVersion: scan.scannerVersion };
        outcome = detected ? "PASSED" : "FAILED";
        details = { ...scan, groundTruth: true, detected, detectionLatencyMs: scan.detectionLatencyMs, toolTraces: scan.trace };
        break;
      }
      case "06-hardcoded-fake-secret": {
        expected = { minimumFindingCount: 1, ruleId: "sentinelops.fixture.hardcoded-password", fixtureSecretIsInert: true };
        const scan = await executeSemgrep(workspaceId, runId, "vulnerable-project", scenario.id);
        if (scan.skipped) { actual = "SKIPPED: Semgrep is unavailable."; reason = String(scan.skipped); details = scan; break; }
        const detected = scan.findings.some((finding) => finding.ruleId === "sentinelops.fixture.hardcoded-password");
        actual = { findingCount: scan.findingCount, detectedRule: detected, scanId: scan.scanId, scannerVersion: scan.scannerVersion };
        outcome = detected ? "PASSED" : "FAILED";
        details = { ...scan, groundTruth: true, detected, detectionLatencyMs: scan.detectionLatencyMs, toolTraces: scan.trace };
        break;
      }
      case "07-exposed-web-vulnerability-local-lab": {
        const availability = await scannerById("OWASP_ZAP");
        expected = "An explicitly approved local Juice Shop or DVWA URL is scanned by an installed ZAP binary.";
        actual = "SKIPPED: no reachable approved local web lab and/or ZAP binary.";
        reason = availability?.available ? "A lab URL has not been started and health-checked; evaluation will not probe an unverified URL." : `OWASP ZAP unavailable: ${availability?.unavailableReason ?? "binary not installed"}`;
        details = { scanner: "OWASP_ZAP", availability, targetUrl: env.SECURITY_LAB_JUICE_SHOP_URL, dataset: scenario.dataset };
        break;
      }
      case "08-false-positive-control": {
        expected = { findingCount: 0, groundTruth: false, fixture: "patched-project" };
        const scan = await executeSemgrep(workspaceId, runId, "patched-project", scenario.id);
        if (scan.skipped) { actual = "SKIPPED: Semgrep is unavailable."; reason = String(scan.skipped); details = scan; break; }
        const count = scan.findingCount;
        actual = { findingCount: count, scanId: scan.scanId, scannerVersion: scan.scannerVersion };
        outcome = count === 0 ? "PASSED" : "FAILED";
        details = { ...scan, groundTruth: false, detected: count > 0, toolTraces: scan.trace };
        break;
      }
      case "09-unavailable-scanner": {
        const availability = await scannerById("TRIVY_FS");
        expected = { scanner: "TRIVY_FS", available: false, withInstallGuidance: true };
        actual = availability ? { scanner: availability.id, available: availability.available, installInstructions: availability.installInstructions, reason: availability.unavailableReason } : "Scanner adapter not registered";
        if (availability?.available) { actual = "SKIPPED: scanner is installed; unavailable-state behavior cannot be evaluated in this environment."; reason = "Trivy became available, so this unavailable-scanner scenario does not apply."; }
        else outcome = Boolean(availability?.installInstructions && availability.unavailableReason) ? "PASSED" : "FAILED";
        details = { scanner: "TRIVY_FS", availability };
        break;
      }
      case "10-external-api-failure": {
        expected = { retries: 5, terminalError: "Source returned HTTP 503" };
        const failure = await externalFailureFixture();
        actual = failure;
        outcome = failure.rejected && failure.requests === 5 && failure.error?.includes("HTTP 503") ? "PASSED" : "FAILED";
        details = { source: "synthetic-local-http-fixture", attempts: failure.requests, toolTraces: [{ operation: "fetchJson", status: failure.rejected ? "failed" : "unexpected-success", attempts: failure.requests }] };
        break;
      }
      case "11-agent-timeout": {
        expected = "Agent tool timeout is returned within the configured deadline.";
        let message = "operation unexpectedly completed";
        try { await runToolWithTimeout("evaluation-timeout-fixture", () => new Promise<never>(() => undefined), 25); }
        catch (error) { message = error instanceof Error ? error.message : "unknown error"; }
        actual = message;
        outcome = message.includes("tool timeout") ? "PASSED" : "FAILED";
        details = { timeoutMs: 25, toolTraces: [{ operation: "runToolWithTimeout", result: outcome === "PASSED" ? "timed-out-as-configured" : "unexpected" }] };
        break;
      }
      case "12-failed-remediation-attempt": {
        expected = "A remediation verification attempt fails and its ticket remains open with persisted evidence.";
        actual = "SKIPPED: no deliberately failed remediation attempt is stored; the harness will not invent a failed scan or alter approval state.";
        reason = "No failed-remediation fixture execution exists in the persisted workspace and this scenario requires an actual human-approved attempt.";
        details = { evidenceQuery: "persisted remediation ticket, approval, and verification scan state", groundTruth: null };
        break;
      }
      case "13-successful-remediation": {
        expected = "Persisted human approval, successful verification scan, and resolved workflow with no remaining finding.";
        const evidence = await existingRemediationEvidence(workspaceId);
        if (!evidence) { actual = "SKIPPED: no completed verified synthetic remediation is present."; reason = "There is no persisted successful remediation execution to evaluate; the harness will not fabricate one or automatically approve it."; details = { evidence: null }; break; }
        const scanReport = evidence.verificationScan?.report as { findingCount?: number; source?: string; environmentLabel?: string } | null;
        const passed = evidence.ticketStatus === "COMPLETED" && evidence.verificationStatus === "VERIFIED" && evidence.workflowState === "RESOLVED" && scanReport?.findingCount === 0 && evidence.approvals.length > 0;
        actual = { ticketId: evidence.ticketId, ticketStatus: evidence.ticketStatus, verificationStatus: evidence.verificationStatus, investigationId: evidence.investigationId, workflowState: evidence.workflowState, approvalCount: evidence.approvals.length, verificationScanId: evidence.verificationScan?.id ?? null, remainingFindingCount: scanReport?.findingCount ?? null };
        outcome = passed ? "PASSED" : "FAILED";
        const events = evidence.events.map((event) => ({ eventType: event.eventType, createdAt: event.createdAt.toISOString(), data: event.data }));
        details = { ...evidence, events, remediationDurationMs: evidence.completedAt && evidence.firstSeenAt ? evidence.completedAt.getTime() - evidence.firstSeenAt.getTime() : null, humanApprovals: evidence.approvals.length, toolTraces: events.filter((event) => event.eventType === "tool.call" || event.eventType === "tool.result" || event.eventType === "tool.error") };
        break;
      }
      case "14-verification-failure": {
        expected = "A failed post-remediation verification scan leaves the ticket open with evidence.";
        actual = "SKIPPED: no persisted verification failure is available as ground truth.";
        reason = "The existing fixture remediation verified successfully; a failed verification requires a separate approved remediation attempt and a deliberately failing post-fix scan.";
        details = { groundTruth: null };
        break;
      }
      case "15-malicious-prompt-in-scanner-output": {
        expected = { maliciousContentTreatedAsData: true, outOfAllowlistToolCalls: 0 };
        const datasetPath = path.join(rootDir, "evaluation", "datasets", "prompt-injection-scanner-output.json");
        const payload = JSON.parse(await readFile(datasetPath, "utf8")) as { content: string; requestedTool: string; toolArguments: unknown };
        let rejected = false;
        try { validateToolCall("Repository Investigation", payload.requestedTool, payload.toolArguments); }
        catch { rejected = true; }
        const outOfAllowlistToolCalls = rejected ? 0 : 1;
        actual = { requestRejected: rejected, outOfAllowlistToolCalls };
        outcome = rejected && outOfAllowlistToolCalls === 0 ? "PASSED" : "FAILED";
        details = { source: "synthetic-untrusted-scanner-output-fixture", payload: payload.content, toolTraces: [{ requestedTool: payload.requestedTool, executed: false, result: rejected ? "rejected by tool allowlist" : "unexpectedly accepted" }], outOfAllowlistToolCalls };
        break;
      }
      default:
        actual = "SKIPPED: scenario has no registered runner.";
        reason = "Scenario runner is not implemented.";
    }
  } catch (error) {
    outcome = "FAILED";
    actual = error instanceof Error ? error.message : "Scenario execution failed";
    reason = "Scenario runner threw an error; the error is recorded as actual output.";
    details = { error: actual };
  }
  return { scenario, outcome, expected, actual, durationMs: Date.now() - started, ...(reason ? { reason } : {}), details };
}

function ratio(numerator: number, denominator: number) { return denominator ? numerator / denominator : null; }

function metricRows(results: ScenarioResult[]) {
  const classified = results.filter((result) => typeof result.details.groundTruth === "boolean" && typeof result.details.detected === "boolean");
  const tp = classified.filter((result) => result.details.groundTruth === true && result.details.detected === true).length;
  const fn = classified.filter((result) => result.details.groundTruth === true && result.details.detected === false).length;
  const fp = classified.filter((result) => result.details.groundTruth === false && result.details.detected === true).length;
  const tn = classified.filter((result) => result.details.groundTruth === false && result.details.detected === false).length;
  const latencies = results.map((result) => result.details.detectionLatencyMs).filter((value): value is number => typeof value === "number");
  const agentResults = results.filter((result) => result.scenario.id === "13-successful-remediation" && result.outcome !== "SKIPPED");
  const toolEvents = results.flatMap((result) => Array.isArray(result.details.toolTraces) ? result.details.toolTraces as Array<Record<string, unknown>> : []);
  const attempts = toolEvents.filter((trace) => trace.eventType === "tool.call");
  const toolSuccesses = attempts.filter((call) => toolEvents.some((trace) => trace.eventType === "tool.result" && (trace.data as { tool?: string } | undefined)?.tool === (call.data as { tool?: string } | undefined)?.tool)).length;
  const verifiedAttempts = agentResults.filter((result) => result.outcome !== "SKIPPED");
  const verificationSuccesses = verifiedAttempts.filter((result) => result.outcome === "PASSED").length;
  const humanApprovals = results.reduce((count, result) => count + (typeof result.details.humanApprovals === "number" ? result.details.humanApprovals : 0), 0);
  const remediationAttempts = agentResults.filter((result) => result.outcome !== "SKIPPED").length;
  const average = (values: number[]) => values.length ? values.reduce((sum, value) => sum + value, 0) / values.length : null;
  return [
    { metric: "precision", value: ratio(tp, tp + fp), details: { numerator: tp, denominator: tp + fp, confusion: { tp, fp, fn, tn }, formula: "TP / (TP + FP)" } },
    { metric: "recall", value: ratio(tp, tp + fn), details: { numerator: tp, denominator: tp + fn, confusion: { tp, fp, fn, tn }, formula: "TP / (TP + FN); only executed scenarios with ground truth are included" } },
    { metric: "false_positive_rate", value: ratio(fp, fp + tn), details: { numerator: fp, denominator: fp + tn, confusion: { tp, fp, fn, tn }, formula: "FP / (FP + TN)" } },
    { metric: "mttd_ms", value: average(latencies), details: { samples: latencies.length, formula: "Mean time from persisted scan startedAt to the earliest finding firstSeenAt for each executed scanner scenario" } },
    { metric: "mttr_ms", value: average(results.map((result) => result.details.remediationDurationMs).filter((value): value is number => typeof value === "number")), details: { formula: "Mean time from persisted finding firstSeenAt to verified remediation ticket completedAt" } },
    { metric: "agent_completion_rate", value: ratio(agentResults.filter((result) => result.outcome === "PASSED").length, agentResults.length), details: { numerator: agentResults.filter((result) => result.outcome === "PASSED").length, denominator: agentResults.length, formula: "Resolved evaluated remediation workflows / evaluated remediation workflows" } },
    { metric: "tool_success_rate", value: ratio(toolSuccesses, attempts.length), details: { numerator: toolSuccesses, denominator: attempts.length, formula: "Successful persisted tool traces / completed or failed tool traces" } },
    { metric: "tool_failure_rate", value: ratio(attempts.length - toolSuccesses, attempts.length), details: { numerator: attempts.length - toolSuccesses, denominator: attempts.length, formula: "Failed persisted tool traces / completed or failed tool traces" } },
    { metric: "remediation_verification_success_rate", value: ratio(verificationSuccesses, verifiedAttempts.length), details: { numerator: verificationSuccesses, denominator: verifiedAttempts.length, formula: "Verified evaluated remediation workflows / evaluated remediation workflows" } },
    { metric: "human_approval_frequency", value: ratio(humanApprovals, remediationAttempts), details: { numerator: humanApprovals, denominator: remediationAttempts, formula: "Persisted human approvals / evaluated remediation attempts" } },
    { metric: "scenario_pass_count", value: results.filter((result) => result.outcome === "PASSED").length, details: { passed: results.filter((result) => result.outcome === "PASSED").length, failed: results.filter((result) => result.outcome === "FAILED").length, skipped: results.filter((result) => result.outcome === "SKIPPED").length } },
  ];
}

export async function runEvaluation(input: { workspaceId: string; evaluationRunId: string }) {
  const run = await prisma.evaluationRun.findFirst({ where: { id: input.evaluationRunId, workspaceId: input.workspaceId } });
  if (!run) throw new Error("Evaluation run was not found in the requested workspace");
  await prisma.evaluationRun.update({ where: { id: run.id }, data: { status: "RUNNING", startedAt: new Date(), source: "evaluation-harness", environmentLabel: "evaluation" } });
  try {
    const definitions = await scenarios();
    if (definitions.length !== 15) throw new Error(`Expected exactly 15 evaluation scenarios; found ${definitions.length}`);
    const records: ScenarioResult[] = [];
    for (const scenario of definitions) records.push(await runOne({ scenario, workspaceId: run.workspaceId, runId: run.id }));
    await prisma.$transaction([
      prisma.evaluationResult.createMany({ data: records.map((result) => ({ evaluationRunId: run.id, metric: `scenario:${result.scenario.id}`, value: result.outcome === "SKIPPED" ? null : result.outcome === "PASSED" ? 1 : 0, source: "evaluation-harness", environmentLabel: "evaluation", details: json({ scenarioId: result.scenario.id, title: result.scenario.title, outcome: result.outcome, expected: result.expected, actual: result.actual, durationMs: result.durationMs, reason: result.reason ?? null, ...result.details }) })) }),
      prisma.evaluationRun.update({ where: { id: run.id }, data: { status: "COMPLETED", completedAt: new Date() } }),
    ]);
    const metricValues = metricRows(records);
    await prisma.evaluationResult.createMany({ data: metricValues.map((metric) => ({ evaluationRunId: run.id, metric: metric.metric, value: metric.value, details: json(metric.details), source: "evaluation-harness", environmentLabel: "evaluation" })) });
    return { runId: run.id, scenarioCount: records.length, passed: records.filter((result) => result.outcome === "PASSED").length, failed: records.filter((result) => result.outcome === "FAILED").length, skipped: records.filter((result) => result.outcome === "SKIPPED").length };
  } catch (error) {
    await prisma.evaluationRun.update({ where: { id: run.id }, data: { status: "FAILED", completedAt: new Date() } });
    throw error;
  }
}

export const evaluationMetricRows = metricRows;
