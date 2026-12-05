import { prisma } from "../src/index.js";
import { env } from "@sentinel/config";
import { hashPassword } from "@sentinel/security";

const source = "synthetic-demo";
const environmentLabel = "demo";

async function main() {
  if (env.NODE_ENV === "production") throw new Error("The synthetic demonstration seed is disabled in production");

  const roleDefinitions = [
    { key: "admin", name: "Administrator", canApprove: true, permissions: ["workspace:read", "workspace:manage", "assets:write", "vulnerabilities:read", "audit:read", "integrations:manage", "users:manage"] },
    { key: "analyst", name: "Security Analyst", canApprove: false, permissions: ["workspace:read", "assets:write", "vulnerabilities:read", "audit:read", "integrations:read"] },
    { key: "viewer", name: "Viewer", canApprove: false, permissions: ["workspace:read", "assets:read", "vulnerabilities:read", "audit:read"] },
    { key: "agent", name: "Non-human Agent", canApprove: false, permissions: ["workspace:read", "assets:read", "vulnerabilities:read", "findings:write"] },
  ] as const;
  const roles = new Map<string, string>();
  for (const role of roleDefinitions) {
    const stored = await prisma.role.upsert({
      where: { key: role.key },
      create: { ...role, permissions: [...role.permissions] },
      update: { name: role.name, canApprove: role.canApprove, permissions: [...role.permissions] },
    });
    roles.set(role.key, stored.id);
  }

  const workspace = await prisma.workspace.upsert({
    where: { slug: "sentinel-demo" },
    create: { name: "Sentinel Demo", slug: "sentinel-demo", source, environmentLabel },
    update: { name: "Sentinel Demo", source, environmentLabel },
  });
  const email = env.DEMO_ADMIN_EMAIL.toLowerCase();
  const user = await prisma.user.upsert({
    where: { email },
    create: { email, fullName: "Sentinel Demo Admin", passwordHash: await hashPassword(env.DEMO_ADMIN_PASSWORD) },
    update: { fullName: "Sentinel Demo Admin", passwordHash: await hashPassword(env.DEMO_ADMIN_PASSWORD), isActive: true },
  });
  await prisma.workspaceMembership.upsert({
    where: { userId_workspaceId: { userId: user.id, workspaceId: workspace.id } },
    create: { userId: user.id, workspaceId: workspace.id, roleId: roles.get("admin")! },
    update: { roleId: roles.get("admin")! },
  });

  const assets = [
    { id: "demo_asset_repository", name: "payments-api", kind: "REPOSITORY" as const, owner: "Platform Security", criticality: "CRITICAL" as const, exposure: "INTERNET" as const, riskScore: 81 },
    { id: "demo_asset_application", name: "customer-portal", kind: "APPLICATION" as const, owner: "Digital Products", criticality: "HIGH" as const, exposure: "INTERNET" as const, riskScore: 62 },
    { id: "demo_asset_cloud", name: "production-storage", kind: "CLOUD_RESOURCE" as const, owner: "Cloud Operations", criticality: "MEDIUM" as const, exposure: "INTERNAL" as const, riskScore: 18 },
  ];
  for (const asset of assets) {
    await prisma.asset.upsert({
      where: { id: asset.id },
      create: { ...asset, workspaceId: workspace.id, environmentLabel, source, authorized: false },
      update: { ...asset, workspaceId: workspace.id, environmentLabel, source },
    });
  }

  const vulnerabilities = [
    { id: "demo_vulnerability_critical", cveId: "SYNTHETIC-2026-001", title: "Synthetic remote request parsing weakness", description: "Synthetic demonstration record. This is not a real CVE or advisory.", severity: "CRITICAL" as const, cvssScore: 9.4, epssScore: null, kev: false, ecosystem: "npm", packageName: "@demo/request-parser", affectedVersions: "< 4.2.0", fixedVersion: "4.2.0", status: "OPEN" as const },
    { id: "demo_vulnerability_high", cveId: "SYNTHETIC-2026-002", title: "Synthetic authorization boundary issue", description: "Synthetic demonstration record. This is not a real CVE or advisory.", severity: "HIGH" as const, cvssScore: 7.6, epssScore: null, kev: false, ecosystem: "npm", packageName: "@demo/identity-core", affectedVersions: "< 2.8.3", fixedVersion: "2.8.3", status: "IN_PROGRESS" as const },
    { id: "demo_vulnerability_medium", cveId: "SYNTHETIC-2026-003", title: "Synthetic dependency information exposure", description: "Synthetic demonstration record. This is not a real CVE or advisory.", severity: "MEDIUM" as const, cvssScore: 5.1, epssScore: null, kev: false, ecosystem: "npm", packageName: "@demo/log-helper", affectedVersions: "2.0.0 - 2.3.1", fixedVersion: null, status: "OPEN" as const },
  ];
  for (const vulnerability of vulnerabilities) {
    await prisma.vulnerability.upsert({
      where: { id: vulnerability.id },
      create: { ...vulnerability, workspaceId: workspace.id, source, environmentLabel, firstDiscoveredAt: new Date(Date.now() - 2 * 86400000), lastUpdatedAt: new Date() },
      update: { ...vulnerability, workspaceId: workspace.id, source, environmentLabel, lastUpdatedAt: new Date() },
    });
  }

  const findingRows = [
    { id: "demo_finding_critical", assetId: assets[0]!.id, vulnerabilityId: vulnerabilities[0]!.id, riskScore: 92 },
    { id: "demo_finding_high", assetId: assets[0]!.id, vulnerabilityId: vulnerabilities[1]!.id, riskScore: 71 },
    { id: "demo_finding_medium", assetId: assets[1]!.id, vulnerabilityId: vulnerabilities[2]!.id, riskScore: 43 },
  ];
  for (const finding of findingRows) {
    await prisma.finding.upsert({
      where: { assetId_vulnerabilityId: { assetId: finding.assetId, vulnerabilityId: finding.vulnerabilityId } },
      create: { ...finding, workspaceId: workspace.id, source, environmentLabel },
      update: { ...finding, workspaceId: workspace.id, source, environmentLabel },
    });
  }

  const providers = ["GITHUB", "NVD", "CISA_KEV", "EPSS", "OSV", "SEMGREP", "TRIVY", "OWASP_ZAP", "GITLEAKS", "LLM", "NOTIFICATIONS"] as const;
  for (const provider of providers) {
    await prisma.integration.upsert({
      where: { workspaceId_provider: { workspaceId: workspace.id, provider } },
      create: { workspaceId: workspace.id, provider, enabled: false, connectionStatus: "NOT_CONFIGURED", config: {}, source, environmentLabel },
      update: { enabled: false, connectionStatus: "NOT_CONFIGURED", source, environmentLabel },
    });
  }

  if (await prisma.auditEvent.count({ where: { workspaceId: workspace.id } }) === 0) {
    await prisma.auditEvent.create({ data: {
      workspaceId: workspace.id,
      actorLabel: "SentinelOps synthetic demo seed",
      actorRole: "system",
      action: "demo.seed",
      resourceType: "workspace",
      resourceId: workspace.id,
      summary: "Created synthetic demonstration records; no external intelligence source was queried",
      source,
      environmentLabel,
    } });
  }

  console.log(`Synthetic demo seed ready for ${email} in workspace ${workspace.slug}. No external threat data was ingested.`);
}

main().catch((error) => {
  console.error("Synthetic seed failed:", error);
  process.exitCode = 1;
}).finally(async () => {
  await prisma.$disconnect();
});
