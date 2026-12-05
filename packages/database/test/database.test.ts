import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { prisma } from "../src/index.js";

describe("PostgreSQL tenant records", () => {
  const suffix = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const workspaceA = `db-test-a-${suffix}`;
  const workspaceB = `db-test-b-${suffix}`;

  beforeAll(async () => {
    await prisma.workspace.createMany({ data: [
      { name: "Database test A", slug: workspaceA, source: "test", environmentLabel: "test" },
      { name: "Database test B", slug: workspaceB, source: "test", environmentLabel: "test" },
    ] });
  });

  afterAll(async () => {
    await prisma.workspace.deleteMany({ where: { slug: { in: [workspaceA, workspaceB] } } });
    await prisma.$disconnect();
  });

  it("keeps assets and vulnerabilities scoped to their owning workspace", async () => {
    const a = await prisma.workspace.findUniqueOrThrow({ where: { slug: workspaceA } });
    const b = await prisma.workspace.findUniqueOrThrow({ where: { slug: workspaceB } });
    const asset = await prisma.asset.create({ data: { workspaceId: a.id, name: "tenant-a-record", kind: "REPOSITORY", criticality: "HIGH", environmentLabel: "test", exposure: "INTERNAL", source: "test" } });
    const vulnerability = await prisma.vulnerability.create({ data: { workspaceId: a.id, cveId: `TEST-${suffix}`, title: "Database test record", severity: "LOW", source: "test", environmentLabel: "test" } });
    await prisma.finding.create({ data: { workspaceId: a.id, assetId: asset.id, vulnerabilityId: vulnerability.id, source: "test", environmentLabel: "test" } });

    const tenantAAssets = await prisma.asset.findMany({ where: { workspaceId: a.id } });
    const tenantBAssets = await prisma.asset.findMany({ where: { workspaceId: b.id } });
    const tenantBFindings = await prisma.finding.findMany({ where: { workspaceId: b.id } });
    expect(tenantAAssets.map((item) => item.id)).toContain(asset.id);
    expect(tenantBAssets.map((item) => item.id)).not.toContain(asset.id);
    expect(tenantBFindings).toHaveLength(0);
  });

  it("enforces workspace-level vulnerability identifier uniqueness", async () => {
    const workspace = await prisma.workspace.findUniqueOrThrow({ where: { slug: workspaceA } });
    const cveId = `UNIQUE-${suffix}`;
    await prisma.vulnerability.create({ data: { workspaceId: workspace.id, cveId, title: "Unique key check", severity: "INFO", source: "test", environmentLabel: "test" } });
    await expect(prisma.vulnerability.create({ data: { workspaceId: workspace.id, cveId, title: "Duplicate", severity: "INFO", source: "test", environmentLabel: "test" } })).rejects.toThrow();
  });
});
