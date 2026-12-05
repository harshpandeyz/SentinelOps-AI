import { prisma, type Prisma } from "@sentinel/database";
import { calculateContextualRisk } from "@sentinel/risk";
import { env, rootDir } from "@sentinel/config";
import path from "node:path";
import { realpath } from "node:fs/promises";
import { executeScanner, type ScannerId, type AssetTarget } from "./index.js";

function json(value: unknown): Prisma.InputJsonValue { return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonValue; }

async function isFixturePath(targetPath: string | null): Promise<boolean> {
  if (!targetPath) return false;
  try {
    const [fixtureRoot, target] = await Promise.all([realpath(path.join(rootDir, "security-lab", "fixtures")), realpath(targetPath)]);
    const relative = path.relative(fixtureRoot, target);
    return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
  } catch { return false; }
}

function riskProvenance(vulnerability: { source: string; sourceUrl: string | null; fetchedAt: Date | null; ingestedAt: Date | null } | null) {
  if (!vulnerability?.sourceUrl || !vulnerability.fetchedAt || !vulnerability.ingestedAt) return [];
  return [{ source: vulnerability.source, sourceUrl: vulnerability.sourceUrl, fetchedAt: vulnerability.fetchedAt, ingestedAt: vulnerability.ingestedAt }];
}

export async function runAuthorizedScan(input: { workspaceId: string; scanId: string; options?: Record<string, unknown> }): Promise<{ source: string; findingCount: number; packageCount: number }> {
  const scan = await prisma.scan.findFirst({ where: { id: input.scanId, workspaceId: input.workspaceId }, include: { asset: true } });
  if (!scan) throw new Error("Scan was not found in the requested workspace");
  if (!scan.asset.authorized) throw new Error("Asset authorization is required before scanning");
  const fixture = await isFixturePath(scan.asset.targetPath);
  const source = fixture ? "scanner-fixture" : "scanner-live";
  const environmentLabel = fixture ? "fixture" : scan.asset.environmentLabel;
  const start = new Date();
  const initialLogs = [{ at: start.toISOString(), level: "info", message: `Starting ${scan.scanner}; target authorization verified.` }];
  await prisma.scan.update({ where: { id: scan.id }, data: { status: "RUNNING", startedAt: start, progressPercent: 5, source, environmentLabel, logs: json(initialLogs) } });
  const scanner = scan.scanner as ScannerId;
  const target: AssetTarget = { id: scan.asset.id, name: scan.asset.name, kind: scan.asset.kind, authorized: scan.asset.authorized, targetPath: scan.asset.targetPath, targetUrl: scan.asset.targetUrl, labApproved: scan.asset.labApproved, environmentLabel: scan.asset.environmentLabel };
  const result = await executeScanner(target, scanner, input.options ?? {});
  const completed = new Date();
  const durationMs = completed.getTime() - start.getTime();
  const logEntries = [...initialLogs, { at: completed.toISOString(), level: "info", message: result.summary }];

  for (const packageRecord of result.packages) {
    await prisma.assetPackage.upsert({
      where: { assetId_ecosystem_name_version_path: { assetId: scan.assetId, ecosystem: packageRecord.ecosystem, name: packageRecord.name, version: packageRecord.version, path: packageRecord.path } },
      create: { workspaceId: input.workspaceId, assetId: scan.assetId, ...packageRecord, source, environmentLabel, discoveredAt: completed },
      update: { ...packageRecord, source, environmentLabel, discoveredAt: completed },
    });
  }

  for (const item of result.findings) {
    let vulnerability: { id: string; cvssScore: number | null; epssScore: number | null; kev: boolean | null; source: string; sourceUrl: string | null; fetchedAt: Date | null; ingestedAt: Date | null } | null = null;
    if (item.vulnerabilityId) {
      const cveId = item.vulnerabilityId.toUpperCase();
      const sourceUrl = item.references[0] ?? `https://nvd.nist.gov/vuln/detail/${cveId}`;
      vulnerability = await prisma.vulnerability.upsert({
        where: { workspaceId_cveId: { workspaceId: input.workspaceId, cveId } },
        create: { workspaceId: input.workspaceId, cveId, title: item.title, description: item.description, severity: item.severity, cvssScore: null, kev: null, source: scan.scanner, environmentLabel, sourceUrl, references: json(item.references), firstDiscoveredAt: completed, lastUpdatedAt: completed, fetchedAt: completed, ingestedAt: completed },
        update: { fetchedAt: completed, ingestedAt: completed, lastUpdatedAt: completed, ...(item.references.length ? { references: json(item.references) } : {}) },
        select: { id: true, cvssScore: true, epssScore: true, kev: true, source: true, sourceUrl: true, fetchedAt: true, ingestedAt: true },
      });
      await prisma.scanFinding.create({ data: { workspaceId: input.workspaceId, scanId: scan.id, assetId: scan.assetId, vulnerabilityId: vulnerability.id, rawReference: item.references[0] ?? item.ruleId, source, environmentLabel } });
    }
    const reachability = item.reachability === "CONFIRMED_VULNERABLE" ? "CONFIRMED_VULNERABLE" : item.reachability === "UNREACHABLE" ? "UNREACHABLE" : item.reachability === "POTENTIAL" ? "POTENTIAL" : "UNKNOWN";
    const finding = await prisma.finding.upsert({
      where: { assetId_fingerprint: { assetId: scan.assetId, fingerprint: item.fingerprint } },
      create: {
        workspaceId: input.workspaceId,
        assetId: scan.assetId,
        vulnerabilityId: vulnerability?.id ?? null,
        scanId: scan.id,
        status: "OPEN",
        riskScore: 0,
        reachability,
        scanner: scan.scanner,
        ruleId: item.ruleId,
        title: item.title,
        description: item.description,
        filePath: item.filePath,
        startLine: item.startLine,
        endLine: item.endLine,
        fingerprint: item.fingerprint,
        evidence: json(item.evidence),
        packageName: item.packageName,
        installedVersion: item.installedVersion,
        fixedVersion: item.fixedVersion,
        severity: item.severity,
        source,
        environmentLabel,
        firstSeenAt: completed,
        lastSeenAt: completed,
      },
      update: {
        vulnerabilityId: vulnerability?.id ?? undefined,
        scanId: scan.id,
        status: "OPEN",
        reachability,
        scanner: scan.scanner,
        ruleId: item.ruleId,
        title: item.title,
        description: item.description,
        filePath: item.filePath,
        startLine: item.startLine,
        endLine: item.endLine,
        evidence: json(item.evidence),
        packageName: item.packageName,
        installedVersion: item.installedVersion,
        fixedVersion: item.fixedVersion,
        severity: item.severity,
        source,
        environmentLabel,
        lastSeenAt: completed,
      },
    });
    const risk = calculateContextualRisk({
      cvssScore: vulnerability?.cvssScore ?? null,
      epssScore: vulnerability?.epssScore ?? null,
      kev: vulnerability?.kev ?? null,
      criticality: scan.asset.criticality,
      exposure: scan.asset.exposure,
      environmentLabel,
      reachability,
      sourceProvenance: riskProvenance(vulnerability),
    });
    await prisma.riskAssessment.create({ data: { workspaceId: input.workspaceId, findingId: finding.id, score: risk.score, category: risk.category, inputs: risk.inputs as Prisma.InputJsonValue, explanation: risk.explanation, formula: risk.formula, sourceProvenance: risk.inputs.sourceProvenance as Prisma.InputJsonValue, source, environmentLabel } });
    await prisma.finding.update({ where: { id: finding.id }, data: { riskScore: risk.score } });
  }

  const report = {
    reportVersion: 1,
    source,
    environmentLabel,
    scanner: scan.scanner,
    scannerVersion: result.version,
    asset: { id: scan.asset.id, name: scan.asset.name, kind: scan.asset.kind },
    startedAt: start.toISOString(),
    completedAt: completed.toISOString(),
    durationMs,
    findingCount: result.findings.length,
    packageCount: result.packages.length,
    findings: result.findings,
  };
  const highestRisk = await prisma.finding.aggregate({ where: { workspaceId: input.workspaceId, assetId: scan.assetId, status: { in: ["OPEN", "ACKNOWLEDGED"] } }, _max: { riskScore: true } });
  await prisma.$transaction([
    prisma.scan.update({ where: { id: scan.id }, data: { status: "COMPLETED", progressPercent: 100, completedAt: completed, durationMs, scannerVersion: result.version, logs: json(logEntries), report: json(report), errorMessage: null } }),
    prisma.asset.update({ where: { id: scan.assetId }, data: { lastScanAt: completed, riskScore: highestRisk._max.riskScore ?? 0 } }),
    prisma.auditEvent.create({ data: { workspaceId: input.workspaceId, actorLabel: "SentinelOps scanner worker", actorRole: "system", action: "scanner.scan.completed", resourceType: "scan", resourceId: scan.id, summary: `${scan.scanner} completed for ${scan.asset.name} with ${result.findings.length} findings`, metadata: { scanner: scan.scanner, scannerVersion: result.version, findingCount: result.findings.length, packageCount: result.packages.length, durationMs }, source, environmentLabel } }),
  ]);
  return { source, findingCount: result.findings.length, packageCount: result.packages.length };
}

export async function markScanFailed(input: { workspaceId: string; scanId: string; message: string; retrying: boolean }): Promise<void> {
  const scan = await prisma.scan.findFirst({ where: { id: input.scanId, workspaceId: input.workspaceId }, include: { asset: { select: { name: true, environmentLabel: true } } } });
  if (!scan) return;
  const now = new Date();
  const message = input.message.slice(0, 1000);
  const logs = [...(Array.isArray(scan.logs) ? scan.logs as Array<Record<string, unknown>> : []), { at: now.toISOString(), level: input.retrying ? "warn" : "error", message }].slice(-50);
  await prisma.scan.update({ where: { id: scan.id }, data: { status: input.retrying ? "RUNNING" : "FAILED", progressPercent: input.retrying ? Math.min(90, scan.progressPercent + 10) : 100, completedAt: input.retrying ? null : now, durationMs: input.retrying ? null : Math.max(0, now.getTime() - (scan.startedAt?.getTime() ?? now.getTime())), errorMessage: message, logs: json(logs) } });
  if (!input.retrying) await prisma.auditEvent.create({ data: { workspaceId: input.workspaceId, actorLabel: "SentinelOps scanner worker", actorRole: "system", action: "scanner.scan.failed", resourceType: "scan", resourceId: scan.id, summary: `${scan.scanner} failed for ${scan.asset.name}: ${message}`, source: scan.source, environmentLabel: scan.environmentLabel } });
}

export const scannerPersistenceConfig = { timeoutMs: env.SCANNER_TIMEOUT_MS, maxOutputBytes: env.SCANNER_MAX_OUTPUT_BYTES };
