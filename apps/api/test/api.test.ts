import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { hashPassword } from "@sentinel/security";
import { prisma } from "@sentinel/database";
import { env } from "@sentinel/config";
import { buildServer, createRedis } from "../src/server.js";
import type { FastifyInstance } from "fastify";
import type { Redis } from "ioredis";

const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
const workspaceSlug = `api-test-${suffix}`;
const email = `api-${suffix}@sentinelops.local`;
const password = "Api-Test-Only-password-2026!";

let app: FastifyInstance;
let redis: Redis;
let workspaceId = "";
let userId = "";
let csrfToken = "";
let cookieHeader = "";
let primaryAssetId = "";
let secondWorkspaceId = "";
let secondUserId = "";
let secondEmail = "";

function cookiePairs(header: string | string[] | undefined): string {
  const values = Array.isArray(header) ? header : header ? [header] : [];
  return values.map((value) => value.split(";")[0]!).join("; ");
}

async function loginAs(loginEmail: string, loginPassword: string) {
  const csrf = await app.inject({ method: "GET", url: "/api/auth/csrf" });
  const token = (csrf.json() as { token: string }).token;
  const cookie = cookiePairs(csrf.headers["set-cookie"]);
  const response = await app.inject({
    method: "POST", url: "/api/auth/login", headers: { cookie, "x-csrf-token": token, origin: env.WEB_ORIGIN }, payload: { email: loginEmail, password: loginPassword },
  });
  return { response, token, cookie: [cookie, cookiePairs(response.headers["set-cookie"])].filter(Boolean).join("; ") };
}

describe("API, auth, and tenant authorization", () => {
  beforeAll(async () => {
    const adminRole = await prisma.role.findUniqueOrThrow({ where: { key: "admin" } });
    const workspace = await prisma.workspace.create({ data: { name: "API isolation test", slug: workspaceSlug, source: "test", environmentLabel: "test" } });
    workspaceId = workspace.id;
    const user = await prisma.user.create({ data: { email, fullName: "API Test Admin", passwordHash: await hashPassword(password) } });
    userId = user.id;
    await prisma.workspaceMembership.create({ data: { userId, workspaceId, roleId: adminRole.id } });
    redis = createRedis();
    await redis.connect();
    app = await buildServer({ redis });
  });

  afterAll(async () => {
    await app?.close();
    redis?.disconnect();
    if (secondUserId) await prisma.user.deleteMany({ where: { id: secondUserId } });
    if (secondWorkspaceId) await prisma.workspace.deleteMany({ where: { id: secondWorkspaceId } });
    if (userId) await prisma.user.deleteMany({ where: { id: userId } });
    if (workspaceId) await prisma.workspace.deleteMany({ where: { id: workspaceId } });
    await prisma.$disconnect();
  });

  it("serves liveness, readiness, and OpenAPI docs with request IDs", async () => {
    const health = await app.inject({ method: "GET", url: "/health", headers: { "x-request-id": "health-check-1" } });
    expect(health.statusCode).toBe(200);
    expect(health.json()).toMatchObject({ status: "ok", requestId: "health-check-1" });
    expect(health.headers["x-request-id"]).toBe("health-check-1");
    const ready = await app.inject({ method: "GET", url: "/ready" });
    expect(ready.statusCode).toBe(200);
    expect(ready.json()).toMatchObject({ status: "ready", checks: { database: "ok", redis: "ok" } });
    expect(["ready", "stopped"]).toContain(ready.json().worker);
    const docs = await app.inject({ method: "GET", url: "/docs/json" });
    expect(docs.statusCode).toBe(200);
    expect(docs.json().openapi).toBeTruthy();
  });

  it("requires CSRF and valid credentials, then creates a secure server-side session", async () => {
    const invalidCsrf = await app.inject({ method: "POST", url: "/api/auth/login", payload: { email, password } });
    expect(invalidCsrf.statusCode).toBe(403);
    const invalidLogin = await loginAs(email, "incorrect-password");
    expect(invalidLogin.response.statusCode).toBe(401);
    const signedIn = await loginAs(email, password);
    expect(signedIn.response.statusCode).toBe(200);
    expect(signedIn.response.headers["set-cookie"]?.toString()).toContain("HttpOnly");
    expect(signedIn.response.headers["set-cookie"]?.toString()).toContain("SameSite=Strict");
    csrfToken = signedIn.token;
    cookieHeader = signedIn.cookie;
    const me = await app.inject({ method: "GET", url: "/api/auth/me", headers: { cookie: cookieHeader } });
    expect(me.statusCode).toBe(200);
    expect(me.json().user).toMatchObject({ email, role: "admin" });
    expect(me.json().workspace).toMatchObject({ id: workspaceId, source: "test", environmentLabel: "test" });
  });

  it("writes an asset and audit entry, and rejects cross-origin unsafe requests", async () => {
    const forbiddenOrigin = await app.inject({ method: "POST", url: "/api/assets", headers: { cookie: cookieHeader, "x-csrf-token": csrfToken, origin: "https://attacker.example" }, payload: { name: "blocked", kind: "REPOSITORY", criticality: "LOW", environmentLabel: "test", exposure: "UNKNOWN" } });
    expect(forbiddenOrigin.statusCode).toBe(403);
    const created = await app.inject({ method: "POST", url: "/api/assets", headers: { cookie: cookieHeader, "x-csrf-token": csrfToken, origin: env.WEB_ORIGIN }, payload: { name: "api-test-asset", kind: "REPOSITORY", owner: "Test team", criticality: "HIGH", environmentLabel: "test", exposure: "INTERNAL" } });
    expect(created.statusCode).toBe(201);
    primaryAssetId = created.json().id;
    expect(created.json()).toMatchObject({ name: "api-test-asset", workspaceId, authorized: false, source: "user-created" });
    const audit = await app.inject({ method: "GET", url: "/api/audit-events?search=api-test-asset", headers: { cookie: cookieHeader } });
    expect(audit.statusCode).toBe(200);
    expect(audit.json().items.some((item: { action: string }) => item.action === "asset.create")).toBe(true);
  });

  it("prevents a requester from approving their own remediation action", async () => {
    const ticket = await prisma.remediationTicket.create({ data: { workspaceId, title: "Self approval test", source: "test", environmentLabel: "test" } });
    const approval = await prisma.approval.create({ data: { workspaceId, ticketId: ticket.id, requestedBy: `user:${userId}`, source: "test", environmentLabel: "test" } });
    const response = await app.inject({ method: "POST", url: `/api/approvals/${approval.id}/decision`, headers: { cookie: cookieHeader, "x-csrf-token": csrfToken, origin: env.WEB_ORIGIN }, payload: { decision: "APPROVE", reason: "Self approval must fail" } });
    expect(response.statusCode).toBe(403);
  });

  it("lists and encrypts integration credentials without returning secret values", async () => {
    const secretValue = "api-test-secret-never-return-this";
    const response = await app.inject({ method: "PUT", url: "/api/integrations/GITHUB", headers: { cookie: cookieHeader, "x-csrf-token": csrfToken, origin: env.WEB_ORIGIN }, payload: { enabled: true, config: { endpoint: "https://github.example.test/team/project" }, secret: secretValue } });
    expect(response.statusCode).toBe(200);
    expect(JSON.stringify(response.json())).not.toContain(secretValue);
    expect(response.json()).toMatchObject({ hasSecret: true, connectionStatus: "PENDING_VERIFICATION" });
    const saved = await prisma.integration.findUniqueOrThrow({ where: { workspaceId_provider: { workspaceId, provider: "GITHUB" } } });
    expect(saved.secretCiphertext).toBeTruthy();
    expect(saved.secretCiphertext).not.toContain(secretValue);
    const listed = await app.inject({ method: "GET", url: "/api/integrations", headers: { cookie: cookieHeader } });
    expect(JSON.stringify(listed.json())).not.toContain(secretValue);
    expect(listed.json().items.find((item: { provider: string }) => item.provider === "GITHUB").hasSecret).toBe(true);
    const unsafeConfig = await app.inject({ method: "PUT", url: "/api/integrations/GITHUB", headers: { cookie: cookieHeader, "x-csrf-token": csrfToken, origin: env.WEB_ORIGIN }, payload: { enabled: true, config: { accessToken: secretValue } } });
    expect(unsafeConfig.statusCode).toBe(400);
  });

  it("isolates a second workspace and denies agent mutations", async () => {
    const viewerRole = await prisma.role.findUniqueOrThrow({ where: { key: "viewer" } });
    const agentRole = await prisma.role.findUniqueOrThrow({ where: { key: "agent" } });
    const analystRole = await prisma.role.findUniqueOrThrow({ where: { key: "analyst" } });
    const secondAdminRole = await prisma.role.findUniqueOrThrow({ where: { key: "admin" } });
    expect(agentRole.canApprove).toBe(false);
    const secondWorkspace = await prisma.workspace.create({ data: { name: "Second API workspace", slug: `api-test-b-${suffix}`, source: "test", environmentLabel: "test" } });
    secondWorkspaceId = secondWorkspace.id;
    secondEmail = `viewer-${suffix}@sentinelops.local`;
    const secondUser = await prisma.user.create({ data: { email: secondEmail, fullName: "Viewer Test", passwordHash: await hashPassword(password) } });
    secondUserId = secondUser.id;
    await prisma.workspaceMembership.create({ data: { userId: secondUser.id, workspaceId: secondWorkspace.id, roleId: viewerRole.id } });
    await prisma.asset.create({ data: { workspaceId: secondWorkspace.id, name: "second-tenant-only", kind: "APPLICATION", criticality: "LOW", environmentLabel: "test", exposure: "INTERNAL", source: "test" } });

    const secondSession = await loginAs(secondEmail, password);
    expect(secondSession.response.statusCode).toBe(200);
    const otherAssets = await app.inject({ method: "GET", url: "/api/assets", headers: { cookie: secondSession.cookie } });
    expect(otherAssets.json().items.map((item: { name: string }) => item.name)).toEqual(["second-tenant-only"]);
    expect(otherAssets.json().items.some((item: { id: string }) => item.id === primaryAssetId)).toBe(false);

    // Put a linked record chain in the primary workspace, then exercise each
    // tenant-scoped list and resource endpoint using the other workspace's session.
    const vulnerability = await prisma.vulnerability.create({ data: { workspaceId, cveId: `CVE-2099-${suffix.replaceAll("-", "")}`, title: "Tenant isolation fixture", severity: "HIGH", source: "test", environmentLabel: "test" } });
    const scan = await prisma.scan.create({ data: { workspaceId, assetId: primaryAssetId, scanner: "SEMGREP", source: "test", environmentLabel: "test" } });
    const finding = await prisma.finding.create({ data: { workspaceId, assetId: primaryAssetId, vulnerabilityId: vulnerability.id, scanId: scan.id, title: "Tenant isolation finding", source: "test", environmentLabel: "test" } });
    const investigation = await prisma.investigation.create({ data: { workspaceId, assetId: primaryAssetId, findingId: finding.id, vulnerabilityId: vulnerability.id, title: "Tenant isolation investigation", source: "test", environmentLabel: "test" } });
    const primaryAgentRun = await prisma.agentRun.create({ data: { workspaceId, investigationId: investigation.id, agentName: "Tenant isolation agent", source: "test", environmentLabel: "test" } });
    await prisma.agentEvent.create({ data: { workspaceId, agentRunId: primaryAgentRun.id, eventType: "TEST", message: "Tenant isolated event", source: "test", environmentLabel: "test" } });
    const primaryTicket = await prisma.remediationTicket.create({ data: { workspaceId, findingId: finding.id, title: "Tenant isolation ticket", source: "test", environmentLabel: "test" } });
    const primaryApproval = await prisma.approval.create({ data: { workspaceId, ticketId: primaryTicket.id, requestedBy: `user:${userId}`, source: "test", environmentLabel: "test" } });
    const evaluation = await prisma.evaluationRun.create({ data: { workspaceId, name: "Tenant isolation evaluation", source: "test", environmentLabel: "test" } });
    await prisma.evaluationResult.create({ data: { evaluationRunId: evaluation.id, metric: "tenant-fixture", value: 1, source: "test", environmentLabel: "test" } });
    await prisma.intelligenceSync.create({ data: { workspaceId, provider: "TEST_TENANT", source: "test", environmentLabel: "test" } });
    await prisma.intelligenceRecord.create({ data: { workspaceId, vulnerabilityId: vulnerability.id, provider: "TEST_TENANT", externalId: `tenant-${suffix}`, title: "Tenant isolation intelligence", sourceUrl: "https://example.invalid/advisory", fetchedAt: new Date(), payload: { fixture: true }, source: "test", environmentLabel: "test" } });

    const isolatedLists = [
      ["/api/vulnerabilities", "Tenant isolation fixture"],
      ["/api/findings", "Tenant isolation finding"],
      ["/api/scans", scan.id],
      ["/api/investigations", "Tenant isolation investigation"],
      ["/api/remediation-tickets", "Tenant isolation ticket"],
      ["/api/approvals", primaryApproval.id],
      ["/api/audit-events", "api-test-asset"],
      ["/api/evaluations", "Tenant isolation evaluation"],
      ["/api/intelligence", "Tenant isolation intelligence"],
      ["/api/intelligence/syncs", "TEST_TENANT"],
    ] as const;
    for (const [url, marker] of isolatedLists) {
      const response = await app.inject({ method: "GET", url, headers: { cookie: secondSession.cookie } });
      expect(response.statusCode, url).toBe(200);
      expect(JSON.stringify(response.json()), url).not.toContain(marker);
    }
    const isolatedDashboard = await app.inject({ method: "GET", url: "/api/dashboard", headers: { cookie: secondSession.cookie } });
    expect(isolatedDashboard.statusCode).toBe(200);
    expect(isolatedDashboard.json()).toMatchObject({ totals: { assets: 1, vulnerabilities: 0 } });

    const denied = await app.inject({ method: "POST", url: "/api/assets", headers: { cookie: secondSession.cookie, "x-csrf-token": secondSession.token, origin: env.WEB_ORIGIN }, payload: { name: "viewer-write", kind: "APPLICATION", criticality: "LOW", environmentLabel: "test", exposure: "INTERNAL" } });
    expect(denied.statusCode).toBe(403);
    const viewerUsers = await app.inject({ method: "GET", url: "/api/users", headers: { cookie: secondSession.cookie } });
    expect(viewerUsers.statusCode).toBe(403);
    const viewerIntegrationWrite = await app.inject({ method: "PUT", url: "/api/integrations/GITHUB", headers: { cookie: secondSession.cookie, "x-csrf-token": secondSession.token, origin: env.WEB_ORIGIN }, payload: { enabled: false, config: {} } });
    expect(viewerIntegrationWrite.statusCode).toBe(403);

    await prisma.workspaceMembership.update({ where: { userId_workspaceId: { userId: secondUser.id, workspaceId: secondWorkspace.id } }, data: { roleId: agentRole.id } });
    const agentWrite = await app.inject({ method: "POST", url: "/api/assets", headers: { cookie: secondSession.cookie, "x-csrf-token": secondSession.token, origin: env.WEB_ORIGIN }, payload: { name: "agent-write", kind: "APPLICATION", criticality: "LOW", environmentLabel: "test", exposure: "INTERNAL" } });
    expect(agentWrite.statusCode).toBe(403);
    const agentRun = await prisma.agentRun.create({ data: { workspaceId: secondWorkspace.id, agentName: "Test agent", source: "test", environmentLabel: "test" } });
    const ticket = await prisma.remediationTicket.create({ data: { workspaceId: secondWorkspace.id, title: "Agent approval test", source: "test", environmentLabel: "test" } });
    const approval = await prisma.approval.create({ data: { workspaceId: secondWorkspace.id, ticketId: ticket.id, requestedBy: `agent:${agentRun.id}`, source: "test", environmentLabel: "test" } });
    const agentApproval = await app.inject({ method: "POST", url: `/api/approvals/${approval.id}/decision`, headers: { cookie: secondSession.cookie, "x-csrf-token": secondSession.token, origin: env.WEB_ORIGIN }, payload: { decision: "APPROVE", reason: "Agent cannot approve" } });
    expect(agentApproval.statusCode).toBe(403);

    await prisma.workspaceMembership.update({ where: { userId_workspaceId: { userId: secondUser.id, workspaceId: secondWorkspace.id } }, data: { roleId: analystRole.id } });
    const analystUsers = await app.inject({ method: "GET", url: "/api/users", headers: { cookie: secondSession.cookie } });
    expect(analystUsers.statusCode).toBe(403);
    const analystIntegrationWrite = await app.inject({ method: "PUT", url: "/api/integrations/GITHUB", headers: { cookie: secondSession.cookie, "x-csrf-token": secondSession.token, origin: env.WEB_ORIGIN }, payload: { enabled: false, config: {} } });
    expect(analystIntegrationWrite.statusCode).toBe(403);

    // Elevate only for read and approval-object ownership checks; tenant scoping
    // must still hide records even from an administrator in another workspace.
    await prisma.workspaceMembership.update({ where: { userId_workspaceId: { userId: secondUser.id, workspaceId: secondWorkspace.id } }, data: { roleId: secondAdminRole.id } });
    const otherAdmin = await app.inject({ method: "GET", url: "/api/auth/me", headers: { cookie: secondSession.cookie } });
    expect(otherAdmin.json().user.role).toBe("admin");
    for (const url of [
      `/api/assets/${primaryAssetId}`,
      `/api/vulnerabilities/${vulnerability.id}`,
      `/api/scans/${scan.id}`,
      `/api/scans/${scan.id}/report`,
      `/api/investigations/${investigation.id}`,
      `/api/evaluations/${evaluation.id}/report`,
    ]) {
      const response = await app.inject({ method: "GET", url, headers: { cookie: secondSession.cookie } });
      expect(response.statusCode, url).toBe(404);
    }
    const crossWorkspaceRisk = await app.inject({ method: "POST", url: `/api/findings/${finding.id}/risk`, headers: { cookie: secondSession.cookie, "x-csrf-token": secondSession.token, origin: env.WEB_ORIGIN }, payload: {} });
    expect(crossWorkspaceRisk.statusCode).toBe(404);
    const crossWorkspaceApproval = await app.inject({ method: "POST", url: `/api/approvals/${primaryApproval.id}/decision`, headers: { cookie: secondSession.cookie, "x-csrf-token": secondSession.token, origin: env.WEB_ORIGIN }, payload: { decision: "APPROVE", reason: "Cross-workspace approval must fail" } });
    expect(crossWorkspaceApproval.statusCode).toBe(404);
  });

  it("logs out and invalidates the stored session", async () => {
    const logout = await app.inject({ method: "POST", url: "/api/auth/logout", headers: { cookie: cookieHeader, "x-csrf-token": csrfToken, origin: env.WEB_ORIGIN } });
    expect(logout.statusCode).toBe(200);
    const me = await app.inject({ method: "GET", url: "/api/auth/me", headers: { cookie: cookieHeader } });
    expect(me.statusCode).toBe(401);
  });

  it("throttles excessive API requests with a retry interval", async () => {
    let limited: Awaited<ReturnType<typeof app.inject>> | undefined;
    for (let index = 0; index < 350; index += 1) {
      const response = await app.inject({ method: "GET", url: "/health" });
      if (response.statusCode === 429) { limited = response; break; }
    }
    expect(limited?.statusCode).toBe(429);
    expect(limited?.headers["retry-after"]).toBeTruthy();
  });
});
