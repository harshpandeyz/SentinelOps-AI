import { randomBytes } from "node:crypto";
import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import swagger from "@fastify/swagger";
import swaggerUi from "@fastify/swagger-ui";
import { Redis } from "ioredis";
import { z, ZodError } from "zod";
import { prisma, type Prisma } from "@sentinel/database";
import { env } from "@sentinel/config";
import { hashSessionToken, safeEqual, verifyPassword, encryptSecret } from "@sentinel/security";
import { assetAuthorizationSchema, assetInputSchema, approvalDecisionSchema, evaluationJobSchema, intelligenceSyncJobSchema, intelligenceSyncSchema, integrationInputSchema, investigationCreateSchema, investigationJobSchema, loginSchema, pageQuerySchema, scannerJobSchema, scannerRunSchema } from "@sentinel/contracts";
import { INTELLIGENCE_SOURCE_URLS } from "@sentinel/intelligence";
import { calculateContextualRisk } from "@sentinel/risk";
import { listScannerAvailability, validateAssetForScanner } from "@sentinel/scanners";
import type { JobQueues } from "./jobs.js";
import { HttpError } from "./errors.js";
import type { AuthenticatedRequest, Principal } from "./types.js";

const sessionCookie = "sentinel_session";
const csrfCookie = "sentinel_csrf";
const csrfHeader = "x-csrf-token";
const providers = ["GITHUB", "NVD", "CISA_KEV", "EPSS", "OSV", "SEMGREP", "TRIVY", "OWASP_ZAP", "GITLEAKS", "LLM", "NOTIFICATIONS"] as const;

function page<T>(items: T[], total: number, pageNumber: number, pageSize: number) {
  return { items, pagination: { page: pageNumber, pageSize, total, totalPages: Math.ceil(total / pageSize) } };
}

function parse<T>(schema: { parse: (value: unknown) => T }, value: unknown): T {
  return schema.parse(value);
}

function requirePrincipal(request: FastifyRequest): AuthenticatedRequest {
  if (!request.principal) throw new HttpError(401, "Authentication required");
  return request as AuthenticatedRequest;
}

function requireRole(request: FastifyRequest, ...roles: string[]): AuthenticatedRequest {
  const principal = requirePrincipal(request);
  if (!roles.includes(principal.principal.roleKey)) throw new HttpError(403, "Your workspace role cannot perform this action");
  return principal;
}

async function audit(request: FastifyRequest, actor: Principal, action: string, resourceType: string, resourceId: string | null, summary: string, metadata?: Record<string, unknown>) {
  await prisma.auditEvent.create({ data: {
    workspaceId: actor.workspaceId,
    actorUserId: actor.userId,
    actorLabel: actor.fullName,
    actorRole: actor.roleKey,
    action,
    resourceType,
    resourceId,
    summary,
    metadata: metadata as Prisma.InputJsonValue | undefined,
    requestId: request.id,
    source: "user-action",
    environmentLabel: actor.environmentLabel,
  } });
}

function safeIntegration(integration: { provider: string; enabled: boolean; connectionStatus: string; config: unknown; secretCiphertext: string | null; lastCheckedAt: Date | null; updatedAt: Date }) {
  return {
    provider: integration.provider,
    enabled: integration.enabled,
    connectionStatus: integration.connectionStatus,
    config: publicConfig(integration.config),
    hasSecret: Boolean(integration.secretCiphertext),
    lastCheckedAt: integration.lastCheckedAt,
    updatedAt: integration.updatedAt,
  };
}

function publicConfig(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  const sensitive = /(secret|token|password|api.?key|credential)/i;
  return Object.fromEntries(Object.entries(value).filter(([key]) => !sensitive.test(key)).map(([key, nested]) => [key, nested && typeof nested === "object" && !Array.isArray(nested) ? publicConfig(nested) : nested]));
}

function rejectSecretConfig(value: unknown): void {
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const sensitive = /(secret|token|password|api.?key|credential)/i;
  for (const [key, nested] of Object.entries(value)) {
    if (sensitive.test(key)) throw new HttpError(400, "Place credentials in the write-only secret field, not config");
    if (nested && typeof nested === "object") rejectSecretConfig(nested);
  }
}

export interface ServerOptions {
  redis?: Redis;
  jobs?: JobQueues;
  skipDatabaseSessionLookup?: boolean;
}

export async function buildServer(options: ServerOptions = {}): Promise<FastifyInstance> {
  const app = Fastify({
    logger: { level: env.NODE_ENV === "test" ? "silent" : "info" },
    requestIdHeader: "x-request-id",
    genReqId: (request) => {
      const candidate = request.headers["x-request-id"]?.toString();
      return candidate && /^[A-Za-z0-9._-]{1,128}$/.test(candidate) ? candidate : randomBytes(12).toString("hex");
    },
    trustProxy: false,
    bodyLimit: 1024 * 1024,
  });
  app.decorateRequest("principal", null);
  app.addHook("onSend", async (request, reply, payload) => { reply.header("x-request-id", request.id); return payload; });

  await app.register(helmet, { contentSecurityPolicy: false });
  await app.register(cookie);
  await app.register(cors, { origin: env.WEB_ORIGIN, credentials: true, methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], allowedHeaders: ["content-type", csrfHeader, "x-request-id"] });
  await app.register(rateLimit, { max: 300, timeWindow: "1 minute" });
  await app.register(swagger, {
    openapi: {
      info: { title: "SentinelOps API", version: "0.1.0", description: "Workspace-scoped security operations foundation API" },
      servers: [{ url: `http://localhost:${env.API_PORT}` }],
      tags: [{ name: "health" }, { name: "auth" }, { name: "dashboard" }, { name: "assets" }, { name: "vulnerabilities" }, { name: "audit" }, { name: "integrations" }, { name: "evaluation" }],
    },
  });
  await app.register(swaggerUi, { routePrefix: "/docs" });

  app.addHook("preHandler", async (request, reply) => {
    const unsafe = ["POST", "PUT", "PATCH", "DELETE"].includes(request.method);
    if (unsafe) {
      const origin = request.headers.origin;
      if (origin && origin !== env.WEB_ORIGIN) throw new HttpError(403, "Request origin is not allowed");
      const cookieToken = request.cookies[csrfCookie];
      const headerToken = request.headers[csrfHeader]?.toString();
      if (!cookieToken || !headerToken || !safeEqual(cookieToken, headerToken)) throw new HttpError(403, "CSRF token missing or invalid");
    }
    if (options.skipDatabaseSessionLookup) return;
    const rawToken = request.cookies[sessionCookie];
    if (!rawToken) return;
    const session = await prisma.session.findUnique({
      where: { tokenHash: hashSessionToken(rawToken) },
      include: { user: true, workspace: true },
    });
    if (!session) return;
    if (session.expiresAt <= new Date() || !session.user.isActive) {
      await prisma.session.delete({ where: { id: session.id } }).catch(() => undefined);
      reply.clearCookie(sessionCookie, { path: "/", sameSite: "strict", secure: env.NODE_ENV === "production" });
      return;
    }
    const membership = await prisma.workspaceMembership.findUnique({
      where: { userId_workspaceId: { userId: session.userId, workspaceId: session.workspaceId } },
      include: { role: true },
    });
    if (!membership) return;
    request.principal = {
      userId: session.userId,
      email: session.user.email,
      fullName: session.user.fullName,
      workspaceId: session.workspaceId,
      workspaceName: session.workspace.name,
      workspaceSlug: session.workspace.slug,
      workspaceSource: session.workspace.source,
      environmentLabel: session.workspace.environmentLabel,
      roleKey: membership.role.key,
      roleName: membership.role.name,
      permissions: membership.role.permissions,
      canApprove: membership.role.canApprove,
      sessionId: session.id,
    };
  });

  app.setErrorHandler((error, request, reply) => {
    const statusCode = error instanceof HttpError ? error.statusCode : error instanceof ZodError ? 400 : (error as { statusCode?: number }).statusCode ?? 500;
    const message = error instanceof ZodError ? "Request validation failed" : statusCode >= 500 ? "An unexpected server error occurred" : error instanceof Error ? error.message : "Request failed";
    if (statusCode >= 500) request.log.error({ err: error, requestId: request.id }, "request failed");
    reply.code(statusCode).send({ error: { message, requestId: request.id, ...(error instanceof ZodError ? { issues: error.issues.map(({ path, message: issue }) => ({ path, message: issue })) } : {}) } });
  });

  app.get("/health", { schema: { tags: ["health"], summary: "Liveness check" } }, async (request) => ({ status: "ok", requestId: request.id }));
  app.get("/ready", { schema: { tags: ["health"], summary: "Database and Redis readiness" } }, async (_request, reply) => {
    let database: "ok" | "error" = "error";
    let redisStatus: "ok" | "error" = "error";
    let worker: "ready" | "stopped" | "unknown" = "unknown";
    try { await prisma.$queryRaw`SELECT 1`; database = "ok"; } catch { database = "error"; }
    try { if (options.redis) { await options.redis.ping(); redisStatus = "ok"; worker = await options.redis.get("sentinel:worker:heartbeat") ? "ready" : "stopped"; } } catch { redisStatus = "error"; }
    const status = database === "ok" && redisStatus === "ok" ? "ready" : "not_ready";
    if (status !== "ready") reply.code(503);
    return { status, checks: { database, redis: redisStatus }, worker };
  });

  app.get("/api/auth/csrf", { schema: { tags: ["auth"], summary: "Issue a CSRF token" } }, async (_request, reply) => {
    const token = randomBytes(32).toString("base64url");
    reply.setCookie(csrfCookie, token, { path: "/", sameSite: "strict", secure: env.NODE_ENV === "production", httpOnly: false });
    return { token };
  });

  app.post("/api/auth/login", {
    config: { rateLimit: { max: 8, timeWindow: "15 minutes" } },
    schema: { tags: ["auth"], summary: "Create a workspace session" },
  }, async (request, reply) => {
    const body = parse(loginSchema, request.body);
    const user = await prisma.user.findUnique({ where: { email: body.email.toLowerCase() }, include: { memberships: { include: { workspace: true, role: true }, orderBy: { createdAt: "asc" }, take: 1 } } });
    if (!user || !user.isActive || !(await verifyPassword(user.passwordHash, body.password)) || !user.memberships[0]) throw new HttpError(401, "Email or password is incorrect");
    const rawToken = randomBytes(32).toString("base64url");
    const membership = user.memberships[0];
    const expiresAt = new Date(Date.now() + env.SESSION_TTL_HOURS * 60 * 60 * 1000);
    await prisma.session.create({ data: { tokenHash: hashSessionToken(rawToken), userId: user.id, workspaceId: membership.workspaceId, expiresAt } });
    reply.setCookie(sessionCookie, rawToken, { path: "/", httpOnly: true, sameSite: "strict", secure: env.NODE_ENV === "production", expires: expiresAt });
    await audit(request, { userId: user.id, fullName: user.fullName, roleKey: membership.role.key, workspaceId: membership.workspaceId, environmentLabel: membership.workspace.environmentLabel } as Principal, "auth.login", "session", null, "Signed in");
    return { user: { id: user.id, email: user.email, fullName: user.fullName, role: membership.role.key }, workspace: { id: membership.workspace.id, name: membership.workspace.name, slug: membership.workspace.slug, source: membership.workspace.source, environmentLabel: membership.workspace.environmentLabel } };
  });

  app.post("/api/auth/logout", { schema: { tags: ["auth"], summary: "End the current session" } }, async (request, reply) => {
    if (request.principal) {
      const actor = request.principal;
      await audit(request, actor, "auth.logout", "session", actor.sessionId, "Signed out");
      await prisma.session.delete({ where: { id: actor.sessionId } });
    }
    reply.clearCookie(sessionCookie, { path: "/", sameSite: "strict", secure: env.NODE_ENV === "production" });
    reply.clearCookie(csrfCookie, { path: "/", sameSite: "strict", secure: env.NODE_ENV === "production" });
    return { ok: true };
  });

  app.get("/api/auth/me", { schema: { tags: ["auth"], summary: "Get the current user" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    return { user: { id: actor.userId, email: actor.email, fullName: actor.fullName, role: actor.roleKey, roleName: actor.roleName, canApprove: actor.canApprove }, workspace: { id: actor.workspaceId, name: actor.workspaceName, slug: actor.workspaceSlug, source: actor.workspaceSource, environmentLabel: actor.environmentLabel } };
  });

  app.get("/api/workspaces/me", { schema: { tags: ["auth"], summary: "Get the active workspace" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    return { id: actor.workspaceId, name: actor.workspaceName, slug: actor.workspaceSlug, source: actor.workspaceSource, environmentLabel: actor.environmentLabel };
  });

  app.get("/api/roles", { schema: { tags: ["auth"], summary: "List workspace roles" } }, async (request) => {
    requirePrincipal(request);
    return prisma.role.findMany({ orderBy: { key: "asc" }, select: { key: true, name: true, permissions: true, canApprove: true } });
  });

  app.get("/api/users", { schema: { tags: ["auth"], summary: "List active workspace users" } }, async (request) => {
    const actor = requireRole(request, "admin");
    const memberships = await prisma.workspaceMembership.findMany({ where: { workspaceId: actor.principal.workspaceId }, include: { user: { select: { id: true, email: true, fullName: true, isActive: true, createdAt: true } }, role: { select: { key: true, name: true } } }, orderBy: { createdAt: "asc" } });
    return { items: memberships.map((m) => ({ ...m.user, role: m.role })) };
  });

  app.get("/api/evaluations", { schema: { tags: ["evaluation"], summary: "List workspace evaluation runs and persisted results" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema, request.query);
    const where = { workspaceId: actor.workspaceId };
    const [items, total] = await Promise.all([
      prisma.evaluationRun.findMany({ where, include: { results: { orderBy: { metric: "asc" } } }, orderBy: { createdAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize }),
      prisma.evaluationRun.count({ where }),
    ]);
    return page(items, total, query.page, query.pageSize);
  });

  app.get("/api/evaluations/metrics", { schema: { tags: ["evaluation"], summary: "Read metrics computed from the latest completed evaluation records" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const latest = await prisma.evaluationRun.findFirst({ where: { workspaceId: actor.workspaceId, status: "COMPLETED" }, orderBy: { completedAt: "desc" }, include: { results: { where: { metric: { not: { startsWith: "scenario:" } } }, orderBy: { metric: "asc" } } } });
    return { runId: latest?.id ?? null, completedAt: latest?.completedAt ?? null, source: latest?.source ?? null, environmentLabel: latest?.environmentLabel ?? null, metrics: latest?.results ?? [] };
  });

  app.post("/api/evaluations", { schema: { tags: ["evaluation"], summary: "Queue a real evaluation run in the worker" } }, async (request, reply) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    if (!options.jobs) throw new HttpError(503, "Background worker queue is unavailable. Start the worker with pnpm dev.");
    parse(z.object({}).strict(), request.body ?? {});
    const run = await prisma.evaluationRun.create({ data: { workspaceId: actor.workspaceId, name: `Core evaluation ${new Date().toISOString()}`, status: "QUEUED", source: "evaluation-harness", environmentLabel: "evaluation" } });
    try {
      const payload = parse(evaluationJobSchema, { workspaceId: actor.workspaceId, evaluationRunId: run.id });
      await options.jobs.evaluations.add("evaluation", payload, { jobId: run.id });
    } catch (error) {
      await prisma.evaluationRun.update({ where: { id: run.id }, data: { status: "FAILED", completedAt: new Date() } });
      throw new HttpError(503, error instanceof Error ? `Could not queue evaluation: ${error.message.slice(0, 300)}` : "Could not queue evaluation");
    }
    await audit(request, actor, "evaluation.run.queued", "evaluation-run", run.id, "Queued the 15-scenario evaluation suite");
    reply.code(202);
    return run;
  });

  app.get("/api/evaluations/:id/report", { schema: { tags: ["evaluation"], summary: "Download an evaluation report with expected and actual scenario results" } }, async (request, reply) => {
    const actor = requirePrincipal(request).principal;
    const { id } = request.params as { id: string };
    const run = await prisma.evaluationRun.findFirst({ where: { id, workspaceId: actor.workspaceId }, include: { results: { orderBy: { metric: "asc" } } } });
    if (!run) throw new HttpError(404, "Evaluation run not found");
    reply.header("content-type", "application/json; charset=utf-8").header("content-disposition", `attachment; filename=sentinelops-evaluation-${id}.json`);
    return run;
  });

  app.get("/api/dashboard", { schema: { tags: ["dashboard"], summary: "Workspace dashboard aggregates" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const workspaceId = actor.workspaceId;
    let workerHealth: "ready" | "stopped" | "unknown" = "unknown";
    if (options.redis) {
      try {
        const heartbeat = await options.redis.get("sentinel:worker:heartbeat");
        if (!heartbeat) workerHealth = "stopped";
        else {
          const heartbeatAt = Date.parse(heartbeat);
          workerHealth = Number.isFinite(heartbeatAt) && heartbeatAt <= Date.now() && Date.now() - heartbeatAt <= 15_000 ? "ready" : "stopped";
        }
      } catch { workerHealth = "unknown"; }
    }
    const [assetCount, vulnerabilityCount, criticalCount, highCount, openIncidents, totalTickets, completedTickets, openFindings, exposureRows, openCriticalFindings, openHighFindings, recentActivity, vulnerabilitiesForTrend, completedForTrend] = await Promise.all([
      prisma.asset.count({ where: { workspaceId } }),
      prisma.vulnerability.count({ where: { workspaceId } }),
      prisma.vulnerability.count({ where: { workspaceId, severity: "CRITICAL", status: { in: ["OPEN", "IN_PROGRESS"] } } }),
      prisma.vulnerability.count({ where: { workspaceId, severity: "HIGH", status: { in: ["OPEN", "IN_PROGRESS"] } } }),
      prisma.investigation.count({ where: { workspaceId, status: { in: ["OPEN", "IN_PROGRESS"] } } }),
      prisma.remediationTicket.count({ where: { workspaceId } }),
      prisma.remediationTicket.count({ where: { workspaceId, status: "COMPLETED" } }),
      prisma.finding.count({ where: { workspaceId, status: { in: ["OPEN", "ACKNOWLEDGED"] } } }),
      prisma.asset.groupBy({ by: ["exposure"], where: { workspaceId }, _count: { _all: true } }),
      prisma.finding.count({ where: { workspaceId, status: { in: ["OPEN", "ACKNOWLEDGED"] }, riskScore: { gte: 80 } } }),
      prisma.finding.count({ where: { workspaceId, status: { in: ["OPEN", "ACKNOWLEDGED"] }, riskScore: { gte: 60, lt: 80 } } }),
      prisma.auditEvent.findMany({ where: { workspaceId }, orderBy: { occurredAt: "desc" }, take: 8, select: { id: true, actorLabel: true, action: true, resourceType: true, summary: true, occurredAt: true, source: true, environmentLabel: true } }),
      prisma.vulnerability.findMany({ where: { workspaceId, firstDiscoveredAt: { gte: new Date(Date.now() - 6 * 86400000) } }, select: { firstDiscoveredAt: true } }),
      prisma.remediationTicket.findMany({ where: { workspaceId, completedAt: { not: null, gte: new Date(Date.now() - 6 * 86400000) } }, select: { completedAt: true } }),
    ]);
    const days = Array.from({ length: 7 }, (_, index) => { const date = new Date(); date.setHours(0, 0, 0, 0); date.setDate(date.getDate() - (6 - index)); return date; });
    const countAtDay = (date: Date, day: Date) => date.toDateString() === day.toDateString();
    const discoveryTrend = days.map((day) => ({ date: day.toISOString().slice(0, 10), count: vulnerabilitiesForTrend.filter((row) => countAtDay(row.firstDiscoveredAt, day)).length }));
    const remediationTrend = days.map((day) => ({ date: day.toISOString().slice(0, 10), count: completedForTrend.filter((row) => row.completedAt && countAtDay(row.completedAt, day)).length }));
    const postureScore = Math.max(0, 100 - Math.min(100, openCriticalFindings * 12 + openHighFindings * 5));
    return {
      posture: { score: postureScore, formula: "100 minus 12 per open critical-risk finding and 5 per open high-risk finding, floored at 0" },
      totals: { assets: assetCount, vulnerabilities: vulnerabilityCount, critical: criticalCount, high: highCount, openIncidents, openFindings },
      remediationCompletionRate: totalTickets ? Math.round((completedTickets / totalTickets) * 100) : null,
      riskDistribution: { critical: openCriticalFindings, high: openHighFindings, other: Math.max(0, openFindings - openCriticalFindings - openHighFindings) },
      discoveryTrend,
      remediationTrend,
      assetExposure: exposureRows.map((row) => ({ exposure: row.exposure, count: row._count._all })),
      recentActivity,
      dataLabel: { source: actor.workspaceSource, environment: actor.environmentLabel },
      agentHealth: { worker: workerHealth, source: "redis-heartbeat", heartbeatTtlMs: 15_000 },
    };
  });

  app.get("/api/assets", { schema: { tags: ["assets"], summary: "List workspace assets" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ kind: z.enum(["REPOSITORY", "CONTAINER", "APPLICATION", "CLOUD_RESOURCE"]).optional(), criticality: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.kind ? { kind: query.kind } : {}), ...(query.criticality ? { criticality: query.criticality } : {}), ...(query.search ? { OR: [{ name: { contains: query.search, mode: "insensitive" as const } }, { owner: { contains: query.search, mode: "insensitive" as const } }] } : {}) };
    const [items, total] = await Promise.all([prisma.asset.findMany({ where, orderBy: { updatedAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize, include: { _count: { select: { findings: true } } } }), prisma.asset.count({ where })]);
    return page(items.map(({ _count, ...asset }) => ({ ...asset, vulnerabilityCount: _count.findings })), total, query.page, query.pageSize);
  });

  app.post("/api/assets", { schema: { tags: ["assets"], summary: "Create an asset" } }, async (request, reply) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    const body = parse(assetInputSchema, request.body);
    const asset = await prisma.asset.create({ data: { ...body, workspaceId: actor.workspaceId, source: "user-created" } });
    await audit(request, actor, "asset.create", "asset", asset.id, `Created asset ${asset.name}`);
    reply.code(201);
    return asset;
  });

  app.get("/api/assets/:id", { schema: { tags: ["assets"], summary: "Get an asset with findings and scan history" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const { id } = request.params as { id: string };
    const asset = await prisma.asset.findFirst({ where: { id, workspaceId: actor.workspaceId }, include: { findings: { where: { workspaceId: actor.workspaceId }, include: { vulnerability: true }, orderBy: { updatedAt: "desc" } }, scans: { where: { workspaceId: actor.workspaceId }, orderBy: { createdAt: "desc" }, take: 25 } } });
    if (!asset) throw new HttpError(404, "Asset not found");
    return asset;
  });

  app.patch("/api/assets/:id", { schema: { tags: ["assets"], summary: "Update an asset" } }, async (request) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    const { id } = request.params as { id: string };
    const body = parse(assetInputSchema.partial(), request.body);
    const exists = await prisma.asset.findFirst({ where: { id, workspaceId: actor.workspaceId }, select: { id: true, name: true } });
    if (!exists) throw new HttpError(404, "Asset not found");
    const updated = await prisma.asset.update({ where: { id }, data: body });
    await audit(request, actor, "asset.update", "asset", id, `Updated asset ${updated.name}`);
    return updated;
  });

  app.delete("/api/assets/:id", { schema: { tags: ["assets"], summary: "Delete an asset" } }, async (request, reply) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    const { id } = request.params as { id: string };
    const asset = await prisma.asset.findFirst({ where: { id, workspaceId: actor.workspaceId }, select: { id: true, name: true } });
    if (!asset) throw new HttpError(404, "Asset not found");
    await prisma.asset.delete({ where: { id } });
    await audit(request, actor, "asset.delete", "asset", id, `Deleted asset ${asset.name}`);
    reply.code(204);
    return reply.send();
  });

  app.patch("/api/assets/:id/authorization", { schema: { tags: ["assets"], summary: "Authorize an asset for future scans" } }, async (request) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    const { id } = request.params as { id: string };
    const body = assetAuthorizationSchema.parse(request.body);
    const exists = await prisma.asset.findFirst({ where: { id, workspaceId: actor.workspaceId }, select: { id: true, name: true } });
    if (!exists) throw new HttpError(404, "Asset not found");
    const updated = await prisma.asset.update({ where: { id }, data: {
      authorized: body.authorized,
      authorizedAt: body.authorized ? new Date() : null,
      ...(body.targetPath !== undefined ? { targetPath: body.targetPath } : {}),
      ...(body.targetUrl !== undefined ? { targetUrl: body.targetUrl } : {}),
      labApproved: body.authorized && body.labApproved && body.targetUrl ? true : false,
    } });
    await audit(request, actor, body.authorized ? "asset.authorize" : "asset.deauthorize", "asset", id, `${body.authorized ? "Authorized" : "Removed authorization for"} ${exists.name}`);
    return updated;
  });

  app.get("/api/vulnerabilities", { schema: { tags: ["vulnerabilities"], summary: "Search and filter vulnerabilities" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({
      severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]).optional(),
      risk: z.enum(["critical", "high", "medium", "low"]).optional(),
      kev: z.enum(["true", "false"]).optional(),
      status: z.enum(["OPEN", "IN_PROGRESS", "RESOLVED", "ACCEPTED"]).optional(),
      sortBy: z.enum(["severity", "cvssScore", "epssScore", "firstDiscoveredAt", "lastUpdatedAt", "cveId"]).default("lastUpdatedAt"),
      sortOrder: z.enum(["asc", "desc"]).default("desc"),
    }), request.query);
    const riskCondition = query.risk ? ({ critical: { riskScore: { gte: 80 } }, high: { riskScore: { gte: 60, lt: 80 } }, medium: { riskScore: { gte: 30, lt: 60 } }, low: { riskScore: { lt: 30 } } }[query.risk]) : undefined;
    const where = {
      workspaceId: actor.workspaceId,
      ...(query.severity ? { severity: query.severity } : {}),
      ...(query.kev ? { kev: query.kev === "true" } : {}),
      ...(query.status ? { status: query.status } : {}),
      ...(riskCondition ? { findings: { some: { workspaceId: actor.workspaceId, ...riskCondition } } } : {}),
      ...(query.search ? { OR: [{ cveId: { contains: query.search, mode: "insensitive" as const } }, { title: { contains: query.search, mode: "insensitive" as const } }, { packageName: { contains: query.search, mode: "insensitive" as const } }] } : {}),
    };
    const [items, total] = await Promise.all([prisma.vulnerability.findMany({ where, orderBy: { [query.sortBy]: query.sortOrder }, skip: (query.page - 1) * query.pageSize, take: query.pageSize, include: { _count: { select: { findings: { where: { workspaceId: actor.workspaceId } } } } } }), prisma.vulnerability.count({ where })]);
    return page(items.map(({ _count, ...vulnerability }) => ({ ...vulnerability, affectedAssets: _count.findings, epssScore: vulnerability.epssScore })), total, query.page, query.pageSize);
  });

  app.get("/api/vulnerabilities/:id", { schema: { tags: ["vulnerabilities"], summary: "Get a vulnerability and affected assets" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const { id } = request.params as { id: string };
    const vulnerability = await prisma.vulnerability.findFirst({ where: { id, workspaceId: actor.workspaceId }, include: {
      intelligenceRecords: { where: { workspaceId: actor.workspaceId }, orderBy: { ingestedAt: "desc" }, take: 50, select: { provider: true, externalId: true, title: true, sourceUrl: true, publishedAt: true, modifiedAt: true, fetchedAt: true, ingestedAt: true, source: true, environmentLabel: true } },
      findings: { where: { workspaceId: actor.workspaceId }, include: { asset: true, riskAssessments: { orderBy: { assessedAt: "desc" }, take: 5 } }, orderBy: { riskScore: "desc" } },
    } });
    if (!vulnerability) throw new HttpError(404, "Vulnerability not found");
    return vulnerability;
  });

  app.get("/api/findings", { schema: { tags: ["vulnerabilities"], summary: "List workspace findings" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ status: z.enum(["OPEN", "ACKNOWLEDGED", "RESOLVED", "ACCEPTED"]).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.status ? { status: query.status } : {}), ...(query.search ? { OR: [{ asset: { name: { contains: query.search, mode: "insensitive" as const } } }, { vulnerability: { cveId: { contains: query.search, mode: "insensitive" as const } } }] } : {}) };
    const [items, total] = await Promise.all([prisma.finding.findMany({ where, include: { asset: true, vulnerability: true }, orderBy: { riskScore: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize }), prisma.finding.count({ where })]);
    return page(items, total, query.page, query.pageSize);
  });

  app.get("/api/intelligence", { schema: { tags: ["intelligence"], summary: "List ingested threat intelligence with provenance" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ provider: z.enum(["NVD", "CISA_KEV", "EPSS", "OSV", "GITHUB_SECURITY_ADVISORIES"]).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.provider ? { provider: query.provider } : {}), ...(query.search ? { OR: [{ externalId: { contains: query.search, mode: "insensitive" as const } }, { title: { contains: query.search, mode: "insensitive" as const } }, { summary: { contains: query.search, mode: "insensitive" as const } }] } : {}) };
    const [items, total] = await Promise.all([
      prisma.intelligenceRecord.findMany({ where, orderBy: { ingestedAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize, select: { id: true, provider: true, externalId: true, title: true, summary: true, sourceUrl: true, publishedAt: true, modifiedAt: true, fetchedAt: true, ingestedAt: true, source: true, environmentLabel: true, vulnerability: { select: { id: true, cveId: true, severity: true, cvssScore: true, epssScoreRaw: true, epssPercentileRaw: true, kev: true, packageName: true, affectedVersions: true } } } }),
      prisma.intelligenceRecord.count({ where }),
    ]);
    return page(items, total, query.page, query.pageSize);
  });

  app.get("/api/intelligence/syncs", { schema: { tags: ["intelligence"], summary: "List intelligence sync history" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema, request.query);
    const [items, total] = await Promise.all([
      prisma.intelligenceSync.findMany({ where: { workspaceId: actor.workspaceId }, orderBy: { createdAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize }),
      prisma.intelligenceSync.count({ where: { workspaceId: actor.workspaceId } }),
    ]);
    return page(items, total, query.page, query.pageSize);
  });

  app.post("/api/intelligence/sync", { schema: { tags: ["intelligence"], summary: "Queue one or more live intelligence source syncs" } }, async (request, reply) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    if (!options.jobs) throw new HttpError(503, "Background worker queue is unavailable. Start the worker with pnpm dev.");
    const body = parse(intelligenceSyncSchema, request.body ?? {});
    const providers = body.providers ?? ["NVD", "CISA_KEV", "EPSS", "OSV", "GITHUB_SECURITY_ADVISORIES"];
    const syncs = [];
    for (const provider of providers) {
      const sync = await prisma.intelligenceSync.create({ data: { workspaceId: actor.workspaceId, provider, status: "QUEUED", source: provider, environmentLabel: "live", sourceUrl: INTELLIGENCE_SOURCE_URLS[provider] } });
      const jobData = parse(intelligenceSyncJobSchema, { workspaceId: actor.workspaceId, syncId: sync.id, provider });
      try {
        await options.jobs.intelligence.add("sync", jobData, { jobId: sync.id });
        syncs.push(sync);
        await audit(request, actor, "intelligence.sync.queued", "intelligence-sync", sync.id, `Queued ${provider} intelligence sync`);
      } catch (error) {
        const reason = error instanceof Error ? error.message.slice(0, 500) : "Could not enqueue sync job";
        const failed = await prisma.intelligenceSync.update({ where: { id: sync.id }, data: { status: "FAILED", completedAt: new Date(), errorMessage: reason } });
        syncs.push(failed);
      }
    }
    reply.code(202);
    return { items: syncs };
  });

  app.get("/api/scanners", { schema: { tags: ["scanning"], summary: "Check installed scanner availability and setup instructions" } }, async (request) => {
    requirePrincipal(request);
    return { items: await listScannerAvailability() };
  });

  app.get("/api/scans", { schema: { tags: ["scanning"], summary: "List workspace scan history" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ assetId: z.string().max(128).optional(), scanner: z.string().max(64).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.assetId ? { assetId: query.assetId } : {}), ...(query.scanner ? { scanner: query.scanner } : {}) };
    const [items, total] = await Promise.all([
      prisma.scan.findMany({ where, include: { asset: { select: { id: true, name: true, kind: true } }, _count: { select: { findings: true } } }, orderBy: { createdAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize }),
      prisma.scan.count({ where }),
    ]);
    return page(items.map(({ _count, ...scan }) => ({ ...scan, findingCount: _count.findings })), total, query.page, query.pageSize);
  });

  app.post("/api/scans", { schema: { tags: ["scanning"], summary: "Queue a scan of an authorized registered asset" } }, async (request, reply) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    if (!options.jobs) throw new HttpError(503, "Background worker queue is unavailable. Start the worker with pnpm dev.");
    const body = parse(scannerRunSchema, request.body);
    const asset = await prisma.asset.findFirst({ where: { id: body.assetId, workspaceId: actor.workspaceId } });
    if (!asset) throw new HttpError(404, "Asset not found in this workspace");
    if (!asset.authorized) throw new HttpError(403, "Asset authorization is required before scanning");
    await validateAssetForScanner(asset, body.scanner);
    const scan = await prisma.scan.create({ data: { workspaceId: actor.workspaceId, assetId: asset.id, scanner: body.scanner, status: "QUEUED", source: "scanner-live", environmentLabel: asset.environmentLabel } });
    const jobData = parse(scannerJobSchema, { workspaceId: actor.workspaceId, scanId: scan.id });
    try {
      await options.jobs.scans.add("scan", { ...jobData, options: body.options }, { jobId: scan.id });
    } catch (error) {
      const reason = error instanceof Error ? error.message.slice(0, 500) : "Could not enqueue scan";
      await prisma.scan.update({ where: { id: scan.id }, data: { status: "FAILED", completedAt: new Date(), errorMessage: reason } });
      throw new HttpError(503, "Could not queue scan. Check Redis and worker status.");
    }
    await audit(request, actor, "scanner.scan.queued", "scan", scan.id, `Queued ${body.scanner} scan for ${asset.name}`);
    reply.code(202);
    return scan;
  });

  app.get("/api/scans/:id", { schema: { tags: ["scanning"], summary: "Get scan status, findings, and logs" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const { id } = request.params as { id: string };
    const scan = await prisma.scan.findFirst({ where: { id, workspaceId: actor.workspaceId }, include: { asset: { select: { id: true, name: true, kind: true } }, findings: { where: { workspaceId: actor.workspaceId }, orderBy: { createdAt: "desc" }, include: { vulnerability: true, riskAssessments: { orderBy: { assessedAt: "desc" }, take: 1 } } } } });
    if (!scan) throw new HttpError(404, "Scan not found");
    return scan;
  });

  app.get("/api/scans/:id/report", { schema: { tags: ["scanning"], summary: "Download a sanitized JSON scan report" } }, async (request, reply) => {
    const actor = requirePrincipal(request).principal;
    const { id } = request.params as { id: string };
    const scan = await prisma.scan.findFirst({ where: { id, workspaceId: actor.workspaceId }, select: { id: true, scanner: true, status: true, source: true, environmentLabel: true, startedAt: true, completedAt: true, durationMs: true, report: true, errorMessage: true } });
    if (!scan) throw new HttpError(404, "Scan not found");
    if (!scan.report) throw new HttpError(409, "Scan report is not available yet");
    reply.header("content-type", "application/json; charset=utf-8").header("content-disposition", `attachment; filename=sentinelops-scan-${id}.json`);
    return { scan, report: scan.report };
  });

  app.post("/api/findings/:id/risk", { schema: { tags: ["risk"], summary: "Calculate and persist contextual risk" } }, async (request) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    const { id } = request.params as { id: string };
    const finding = await prisma.finding.findFirst({ where: { id, workspaceId: actor.workspaceId }, include: { asset: true, vulnerability: { include: { intelligenceRecords: { where: { workspaceId: actor.workspaceId }, orderBy: { ingestedAt: "desc" }, take: 20 } } } } });
    if (!finding) throw new HttpError(404, "Finding not found");
    const result = calculateContextualRisk({
      cvssScore: finding.vulnerability?.cvssScore ?? null,
      epssScore: finding.vulnerability?.epssScore ?? null,
      kev: finding.vulnerability?.kev ?? null,
      criticality: finding.asset.criticality,
      exposure: finding.asset.exposure,
      environmentLabel: finding.asset.environmentLabel,
      reachability: finding.reachability,
      sourceProvenance: finding.vulnerability?.intelligenceRecords.map((record) => ({ source: record.provider, sourceUrl: record.sourceUrl, fetchedAt: record.fetchedAt, ingestedAt: record.ingestedAt })) ?? [],
    });
    const assessment = await prisma.riskAssessment.create({ data: { workspaceId: actor.workspaceId, findingId: finding.id, score: result.score, category: result.category, inputs: result.inputs as Prisma.InputJsonValue, explanation: result.explanation, formula: result.formula, sourceProvenance: result.inputs.sourceProvenance as Prisma.InputJsonValue, source: "risk-engine", environmentLabel: finding.asset.environmentLabel } });
    await prisma.finding.update({ where: { id: finding.id }, data: { riskScore: result.score } });
    await audit(request, actor, "risk.assessment.created", "risk-assessment", assessment.id, `Calculated contextual risk for finding ${finding.id}`, { category: result.category, score: result.score, formula: result.formula });
    return { ...assessment, inputs: result.inputs, explanation: result.explanation };
  });

  app.get("/api/investigations", { schema: { tags: ["investigations"], summary: "List persisted workspace investigations" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ status: z.enum(["OPEN", "IN_PROGRESS", "REQUIRES_REVIEW", "CLOSED"]).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.status ? { status: query.status } : {}), ...(query.search ? { OR: [{ title: { contains: query.search, mode: "insensitive" as const } }, { triggerCve: { contains: query.search, mode: "insensitive" as const } }] } : {}) };
    const [items, total] = await Promise.all([
      prisma.investigation.findMany({ where, include: { asset: { select: { id: true, name: true, kind: true } }, finding: { include: { vulnerability: { select: { id: true, cveId: true, severity: true, cvssScore: true } } } }, agentRuns: { orderBy: { createdAt: "desc" }, take: 1, include: { events: { orderBy: { createdAt: "asc" } } } } }, orderBy: { updatedAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize }),
      prisma.investigation.count({ where }),
    ]);
    return page(items, total, query.page, query.pageSize);
  });

  app.post("/api/investigations", { schema: { tags: ["investigations"], summary: "Start a persisted security investigation workflow" } }, async (request, reply) => {
    const actor = requireRole(request, "admin", "analyst").principal;
    if (!options.jobs) throw new HttpError(503, "Background worker queue is unavailable. Start the worker with pnpm dev.");
    const body = parse(investigationCreateSchema, request.body);
    const asset = await prisma.asset.findFirst({ where: { id: body.assetId, workspaceId: actor.workspaceId }, select: { id: true, name: true, authorized: true, source: true, environmentLabel: true } });
    if (!asset) throw new HttpError(404, "Asset not found in this workspace");
    if (!asset.authorized) throw new HttpError(403, "Asset authorization is required before an investigation can scan it");
    const finding = body.findingId ? await prisma.finding.findFirst({ where: { id: body.findingId, workspaceId: actor.workspaceId, assetId: asset.id }, select: { id: true, vulnerabilityId: true, vulnerability: { select: { cveId: true } } } }) : null;
    if (body.findingId && !finding) throw new HttpError(404, "Finding not found for this asset");
    const vulnerability = body.vulnerabilityId ? await prisma.vulnerability.findFirst({ where: { id: body.vulnerabilityId, workspaceId: actor.workspaceId }, select: { id: true, cveId: true } }) : null;
    if (body.vulnerabilityId && !vulnerability) throw new HttpError(404, "Vulnerability not found in this workspace");
    const cveId = body.cveId?.toUpperCase() ?? finding?.vulnerability?.cveId ?? vulnerability?.cveId ?? null;
    const investigation = await prisma.investigation.create({ data: {
      workspaceId: actor.workspaceId,
      assetId: asset.id,
      findingId: finding?.id ?? null,
      vulnerabilityId: vulnerability?.id ?? finding?.vulnerabilityId ?? null,
      triggerCve: cveId,
      scanner: body.scanner,
      title: `${body.scanner} investigation for ${cveId ?? asset.name}`,
      status: "OPEN",
      workflowState: "RECEIVED",
      checkpointThreadId: undefined,
      source: asset.source,
      environmentLabel: asset.environmentLabel,
    } });
    await prisma.agentRun.create({ data: { workspaceId: actor.workspaceId, investigationId: investigation.id, agentName: "SentinelOps Investigation Workflow", status: "QUEUED", source: asset.source, environmentLabel: asset.environmentLabel } });
    const payload = parse(investigationJobSchema, { workspaceId: actor.workspaceId, investigationId: investigation.id, action: "START" });
    try {
      await options.jobs.investigations.add("start", payload, { jobId: investigation.id });
    } catch (error) {
      const message = error instanceof Error ? error.message.slice(0, 500) : "Could not enqueue investigation";
      await prisma.investigation.update({ where: { id: investigation.id }, data: { status: "REQUIRES_REVIEW", workflowState: "FAILED", errorMessage: message } });
      throw new HttpError(503, "Could not queue investigation. Check Redis and worker status.");
    }
    await audit(request, actor, "investigation.start", "investigation", investigation.id, `Started investigation for ${asset.name}`, { scanner: body.scanner, cveId });
    reply.code(202);
    return investigation;
  });

  app.get("/api/investigations/:id", { schema: { tags: ["investigations"], summary: "Read investigation state and persisted execution events" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const { id } = request.params as { id: string };
    const investigation = await prisma.investigation.findFirst({ where: { id, workspaceId: actor.workspaceId }, include: { asset: true, finding: { include: { vulnerability: true, riskAssessments: { orderBy: { assessedAt: "desc" }, take: 5 } } }, agentRuns: { orderBy: { createdAt: "desc" }, include: { events: { orderBy: { createdAt: "asc" } } } } } });
    if (!investigation) throw new HttpError(404, "Investigation not found");
    return investigation;
  });

  app.get("/api/remediation-tickets", { schema: { tags: ["remediation"], summary: "List workspace remediation tickets and approval status" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ status: z.enum(["OPEN", "IN_PROGRESS", "COMPLETED", "BLOCKED", "CANCELLED"]).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.status ? { status: query.status } : {}), ...(query.search ? { OR: [{ title: { contains: query.search, mode: "insensitive" as const } }, { recommendation: { contains: query.search, mode: "insensitive" as const } }] } : {}) };
    const [items, total] = await Promise.all([prisma.remediationTicket.findMany({ where, include: { finding: { include: { asset: { select: { id: true, name: true, owner: true } }, vulnerability: { select: { id: true, cveId: true, title: true, severity: true, cvssScore: true, kev: true } } } }, approvals: { orderBy: { createdAt: "desc" } } }, orderBy: { updatedAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize }), prisma.remediationTicket.count({ where })]);
    return page(items, total, query.page, query.pageSize);
  });

  app.get("/api/approvals", { schema: { tags: ["remediation"], summary: "List human approval requests in this workspace" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ status: z.enum(["PENDING", "APPROVED", "REJECTED", "EXPIRED"]).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.status ? { status: query.status } : {}) };
    const [items, total] = await Promise.all([
      prisma.approval.findMany({
        where,
        include: {
          ticket: {
            include: {
              finding: {
                include: {
                  asset: { select: { id: true, name: true, owner: true } },
                  vulnerability: { select: { id: true, cveId: true, title: true, severity: true } },
                },
              },
            },
          },
        },
        orderBy: { createdAt: "desc" },
        skip: (query.page - 1) * query.pageSize,
        take: query.pageSize,
      }),
      prisma.approval.count({ where }),
    ]);
    return page(items, total, query.page, query.pageSize);
  });

  app.post("/api/approvals/:id/decision", { schema: { tags: ["remediation"], summary: "Approve or reject a remediation action as a human user" } }, async (request, reply) => {
    const authenticated = requirePrincipal(request);
    if (!authenticated.principal.canApprove) throw new HttpError(403, "This workspace role cannot approve remediation");
    const actor = authenticated.principal;
    const { id } = request.params as { id: string };
    const body = parse(approvalDecisionSchema, request.body);
    const approval = await prisma.approval.findFirst({ where: { id, workspaceId: actor.workspaceId }, include: { ticket: { include: { finding: { select: { id: true } } } } } });
    if (!approval) throw new HttpError(404, "Approval request not found");
    if (approval.status !== "PENDING") throw new HttpError(409, "Approval request has already been decided");
    if (approval.expiresAt && approval.expiresAt <= new Date()) {
      await prisma.approval.update({ where: { id }, data: { status: "EXPIRED" } });
      throw new HttpError(409, "Approval request has expired");
    }
    if (approval.requestedBy === `user:${actor.userId}`) throw new HttpError(403, "The requester cannot approve their own remediation action");
    const status = body.decision === "APPROVE" ? "APPROVED" : "REJECTED";
    const changed = await prisma.approval.updateMany({ where: { id, workspaceId: actor.workspaceId, status: "PENDING" }, data: { status, decidedBy: actor.userId, decidedAt: new Date(), decisionNote: body.reason || null, rejectionReason: body.decision === "REJECT" ? body.reason : null } });
    if (changed.count !== 1) throw new HttpError(409, "Approval request has already been decided");
    const decision = await prisma.approval.findUniqueOrThrow({ where: { id } });
    await audit(request, actor, `approval.${body.decision.toLowerCase()}`, "approval", id, `${body.decision === "APPROVE" ? "Approved" : "Rejected"} remediation ticket ${approval.ticketId}`, { ticketId: approval.ticketId, reason: body.reason });
    const ticket = await prisma.remediationTicket.update({ where: { id: approval.ticketId }, data: { status: body.decision === "APPROVE" ? "IN_PROGRESS" : "BLOCKED" } });
    if (approval.ticket.finding) {
      const investigation = await prisma.investigation.findFirst({ where: { workspaceId: actor.workspaceId, findingId: approval.ticket.finding.id }, orderBy: { createdAt: "desc" }, include: { agentRuns: { orderBy: { createdAt: "desc" }, take: 1 } } });
      if (investigation?.agentRuns[0] && options.jobs) {
        try {
          const payload = parse(investigationJobSchema, { workspaceId: actor.workspaceId, investigationId: investigation.id, action: "RESUME" });
          await options.jobs.investigations.add("resume", payload, { jobId: `${investigation.id}-${decision.id}-${decision.status.toLowerCase()}` });
        } catch {
          await prisma.investigation.update({ where: { id: investigation.id }, data: { status: "REQUIRES_REVIEW", errorMessage: "Approval was recorded, but the worker could not resume the investigation. Check worker status and queue again after it recovers." } });
        }
      }
    }
    reply.code(200);
    return { ...decision, ticket };
  });

  app.get("/api/audit-events", { schema: { tags: ["audit"], summary: "Filter workspace audit history" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const query = parse(pageQuerySchema.extend({ action: z.string().trim().max(100).optional() }), request.query);
    const where = { workspaceId: actor.workspaceId, ...(query.action ? { action: { contains: query.action, mode: "insensitive" as const } } : {}), ...(query.search ? { OR: [{ actorLabel: { contains: query.search, mode: "insensitive" as const } }, { summary: { contains: query.search, mode: "insensitive" as const } }, { resourceType: { contains: query.search, mode: "insensitive" as const } }] } : {}) };
    const [items, total] = await Promise.all([prisma.auditEvent.findMany({ where, orderBy: { occurredAt: "desc" }, skip: (query.page - 1) * query.pageSize, take: query.pageSize }), prisma.auditEvent.count({ where })]);
    return page(items, total, query.page, query.pageSize);
  });

  app.get("/api/integrations", { schema: { tags: ["integrations"], summary: "List integration configuration without secrets" } }, async (request) => {
    const actor = requirePrincipal(request).principal;
    const stored = await prisma.integration.findMany({ where: { workspaceId: actor.workspaceId }, orderBy: { provider: "asc" } });
    const byProvider = new Map(stored.map((item) => [item.provider, item]));
    const scannerItems = await listScannerAvailability();
    const scannerProvider: Record<string, string> = { SEMGREP: "SEMGREP", TRIVY: "TRIVY_FS", OWASP_ZAP: "OWASP_ZAP", GITLEAKS: "GITLEAKS" };
    return { items: providers.map((provider) => {
      const existing = byProvider.get(provider as (typeof providers)[number]);
      if (existing) return safeIntegration(existing);
      if (provider === "GITHUB") return { provider, enabled: false, connectionStatus: env.GITHUB_TOKEN ? "PENDING_VERIFICATION" : "PENDING_CREDENTIALS", config: {}, hasSecret: Boolean(env.GITHUB_TOKEN), lastCheckedAt: null, updatedAt: null };
      if (provider === "NVD" && env.NVD_API_KEY) return { provider, enabled: true, connectionStatus: "PENDING_VERIFICATION", config: {}, hasSecret: true, lastCheckedAt: null, updatedAt: null };
      if (provider === "LLM") {
        const configured = Boolean(env.LLM_PROVIDER && env.LLM_API_KEY && env.LLM_MODEL);
        return { provider, enabled: configured, connectionStatus: configured ? "PENDING_VERIFICATION" : "PENDING_CREDENTIALS", config: configured ? { provider: env.LLM_PROVIDER, model: env.LLM_MODEL, baseUrl: env.LLM_BASE_URL } : {}, hasSecret: Boolean(env.LLM_API_KEY), lastCheckedAt: null, updatedAt: null };
      }
      const scannerId = scannerProvider[provider];
      const scanner = scannerId ? scannerItems.find((item) => item.id === scannerId) : undefined;
      if (scanner) return { provider, enabled: scanner.available, connectionStatus: scanner.available ? "CONNECTED" : "NOT_CONFIGURED", config: { version: scanner.version, unavailableReason: scanner.unavailableReason, installInstructions: scanner.installInstructions }, hasSecret: false, lastCheckedAt: new Date(), updatedAt: null };
      return { provider, enabled: false, connectionStatus: "NOT_CONFIGURED", config: {}, hasSecret: false, lastCheckedAt: null, updatedAt: null };
    }) };
  });

  app.put("/api/integrations/:provider", { schema: { tags: ["integrations"], summary: "Update integration config; secret values are write-only" } }, async (request) => {
    const actor = requireRole(request, "admin").principal;
    const { provider: rawProvider } = request.params as { provider: string };
    const provider = rawProvider.toUpperCase().replaceAll("-", "_");
    if (!providers.includes(provider as (typeof providers)[number])) throw new HttpError(404, "Integration provider not found");
    const body = parse(integrationInputSchema, request.body);
    rejectSecretConfig(body.config);
    const prior = await prisma.integration.findUnique({ where: { workspaceId_provider: { workspaceId: actor.workspaceId, provider: provider as (typeof providers)[number] } } });
    let secretCiphertext = prior?.secretCiphertext ?? null;
    if (body.secret) {
      if (!/^[a-f\d]{64}$/i.test(env.INTEGRATION_ENCRYPTION_KEY)) throw new HttpError(503, "Secret storage is not configured. Set INTEGRATION_ENCRYPTION_KEY to a 32-byte hexadecimal key.");
      secretCiphertext = encryptSecret(body.secret, env.INTEGRATION_ENCRYPTION_KEY);
    }
    const connectionStatus = !body.enabled ? "NOT_CONFIGURED" : provider === "NVD" ? "PENDING_VERIFICATION" : secretCiphertext || (provider === "GITHUB" && env.GITHUB_TOKEN) ? "PENDING_VERIFICATION" : "PENDING_CREDENTIALS";
    const integration = await prisma.integration.upsert({
      where: { workspaceId_provider: { workspaceId: actor.workspaceId, provider: provider as (typeof providers)[number] } },
      create: { workspaceId: actor.workspaceId, provider: provider as (typeof providers)[number], enabled: body.enabled, connectionStatus, config: body.config as object, secretCiphertext, source: "user-configured", environmentLabel: actor.environmentLabel },
      update: { enabled: body.enabled, connectionStatus, config: body.config as object, secretCiphertext, source: "user-configured", environmentLabel: actor.environmentLabel },
    });
    await audit(request, actor, "integration.update", "integration", integration.id, `Updated ${provider} integration config`, { enabled: body.enabled, connectionStatus });
    return safeIntegration(integration);
  });

  return app;
}

export async function checkReady(redis: Redis | undefined) {
  const checks = { database: "error" as "ok" | "error", redis: "error" as "ok" | "error" };
  try { await prisma.$queryRaw`SELECT 1`; checks.database = "ok"; } catch { checks.database = "error"; }
  try { if (redis) { await redis.ping(); checks.redis = "ok"; } } catch { checks.redis = "error"; }
  return { status: checks.database === "ok" && checks.redis === "ok" ? "ready" : "not_ready", checks, worker: "unknown" as const };
}

export function createRedis() {
  return new Redis(env.REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1, connectTimeout: 1500, retryStrategy: () => null });
}

