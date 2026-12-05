import { prisma, type Prisma } from "@sentinel/database";
import { env } from "@sentinel/config";
import { decryptSecret } from "@sentinel/security";
import { fetchJson, isoDate, jsonRecord, wait, SourceHttpError } from "./http.js";
import { normalizeGhsaPage, normalizeNvdPage, normalizeOsvResults, parseEpssResponse, parseKevCatalog } from "./normalizers.js";
import { ghsaPageSchema, nvdPageSchema, osvQueryResponseSchema } from "./schemas.js";

export type IntelligenceProvider = "NVD" | "CISA_KEV" | "EPSS" | "OSV" | "GITHUB_SECURITY_ADVISORIES";
export const INTELLIGENCE_SOURCE_URLS: Record<IntelligenceProvider, string> = {
  NVD: "https://services.nvd.nist.gov/rest/json/cves/2.0",
  CISA_KEV: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  EPSS: "https://api.first.org/data/v1/epss",
  OSV: "https://api.osv.dev/v1/query",
  GITHUB_SECURITY_ADVISORIES: "https://api.github.com/advisories",
};

class PendingCredentialsError extends Error {}

function boundedMessage(value: unknown): string {
  const message = value instanceof Error ? value.message : "Source sync failed";
  return message.replace(/(Bearer\s+)[^\s]+/gi, "$1[redacted]").replace(/([?&](?:token|key|api_key)=)[^&\s]+/gi, "$1[redacted]").slice(0, 1000);
}

function severityValue(value: string): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" {
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(value) ? value as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" : "INFO";
}

function json(value: unknown): Prisma.InputJsonValue {
  return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonValue;
}

async function configuredSecret(workspaceId: string, provider: "GITHUB" | "NVD"): Promise<string> {
  const integration = await prisma.integration.findUnique({ where: { workspaceId_provider: { workspaceId, provider } } });
  if (integration?.enabled && integration.secretCiphertext && /^[a-f\d]{64}$/i.test(env.INTEGRATION_ENCRYPTION_KEY)) {
    try { return decryptSecret(integration.secretCiphertext, env.INTEGRATION_ENCRYPTION_KEY); } catch { return ""; }
  }
  return "";
}

async function upsertVulnerability(workspaceId: string, provider: IntelligenceProvider, normalized: ReturnType<typeof normalizeNvdPage>[number], fetchedAt: Date): Promise<string | null> {
  const cveId = normalized.identifier.toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) return null;
  const common = {
    title: normalized.title || cveId,
    description: normalized.summary,
    severity: severityValue(normalized.severity),
    cvssScore: normalized.cvssScore,
    cvssVector: normalized.cvssVector,
    ecosystem: normalized.ecosystem,
    packageName: normalized.packageName,
    affectedVersions: normalized.affectedVersions,
    affectedRanges: json(normalized.affectedRanges),
    references: json(normalized.references),
    source: provider,
    environmentLabel: "live",
    sourceUrl: provider === "NVD" ? `https://nvd.nist.gov/vuln/detail/${cveId}` : normalized.references[0] ?? INTELLIGENCE_SOURCE_URLS[provider],
    publishedAt: normalized.publishedAt,
    modifiedAt: normalized.modifiedAt,
    fetchedAt,
    ingestedAt: new Date(),
    lastUpdatedAt: normalized.modifiedAt ?? fetchedAt,
  };
  const vulnerability = await prisma.vulnerability.upsert({
    where: { workspaceId_cveId: { workspaceId, cveId } },
    create: { workspaceId, cveId, ...common, status: "OPEN", firstDiscoveredAt: normalized.publishedAt ?? fetchedAt },
    update: {
      title: normalized.title || cveId,
      ...(normalized.summary ? { description: normalized.summary } : {}),
      ...(normalized.cvssScore !== null ? { cvssScore: normalized.cvssScore, severity: severityValue(normalized.severity), cvssVector: normalized.cvssVector } : {}),
      ...(normalized.affectedRanges.length ? { affectedRanges: json(normalized.affectedRanges), affectedVersions: normalized.affectedVersions, ecosystem: normalized.ecosystem, packageName: normalized.packageName } : {}),
      ...(normalized.references.length ? { references: json(normalized.references) } : {}),
      environmentLabel: "live",
      publishedAt: normalized.publishedAt ?? undefined,
      modifiedAt: normalized.modifiedAt ?? undefined,
      fetchedAt,
      ingestedAt: new Date(),
      lastUpdatedAt: normalized.modifiedAt ?? fetchedAt,
    },
  });
  return vulnerability.id;
}

async function saveIntelRecord(input: {
  workspaceId: string;
  vulnerabilityId: string | null;
  provider: IntelligenceProvider;
  externalId: string;
  title: string;
  summary: string;
  sourceUrl: string;
  publishedAt: Date | null;
  modifiedAt: Date | null;
  fetchedAt: Date;
  payload: unknown;
}): Promise<boolean> {
  const existing = await prisma.intelligenceRecord.findUnique({ where: { workspaceId_provider_externalId: { workspaceId: input.workspaceId, provider: input.provider, externalId: input.externalId } }, select: { id: true } });
  await prisma.intelligenceRecord.upsert({
    where: { workspaceId_provider_externalId: { workspaceId: input.workspaceId, provider: input.provider, externalId: input.externalId } },
    create: { ...input, payload: json(input.payload), source: input.provider, environmentLabel: "live" },
    update: { ...input, payload: json(input.payload), source: input.provider, environmentLabel: "live", ingestedAt: new Date() },
  });
  return Boolean(existing);
}

async function syncNvd(workspaceId: string): Promise<{ fetched: number; ingested: number; updated: number; cursor: string }> {
  const [cursor, secret] = await Promise.all([
    prisma.intelligenceCursor.findUnique({ where: { workspaceId_provider: { workspaceId, provider: "NVD" } } }),
    configuredSecret(workspaceId, "NVD"),
  ]);
  const end = new Date(Date.now() - 60_000);
  const initialStart = new Date(end.getTime() - 7 * 24 * 60 * 60 * 1000);
  const start = cursor?.lastSuccessAt ? new Date(cursor.lastSuccessAt.getTime() - 5 * 60 * 1000) : initialStart;
  const headers: Record<string, string> = {};
  if (secret || env.NVD_API_KEY) headers.apiKey = secret || env.NVD_API_KEY;
  let offset = 0;
  let total = Number.POSITIVE_INFINITY;
  let fetched = 0;
  let ingested = 0;
  let updated = 0;
  while (offset < total && offset < 50_000) {
    const url = new URL(INTELLIGENCE_SOURCE_URLS.NVD);
    url.searchParams.set("lastModStartDate", start.toISOString());
    url.searchParams.set("lastModEndDate", end.toISOString());
    url.searchParams.set("resultsPerPage", "200");
    url.searchParams.set("startIndex", String(offset));
    const response = await fetchJson(url, { headers });
    const page = nvdPageSchema.parse(response.data);
    const normalized = normalizeNvdPage(response.data);
    total = page.totalResults;
    fetched += normalized.length;
    for (let index = 0; index < normalized.length; index += 1) {
      const item = normalized[index]!;
      const raw = page.vulnerabilities[index]!.cve;
      const vulnerabilityId = await upsertVulnerability(workspaceId, "NVD", item, response.fetchedAt);
      const wasUpdated = await saveIntelRecord({ workspaceId, vulnerabilityId, provider: "NVD", externalId: item.identifier, title: item.title, summary: item.summary, sourceUrl: `https://nvd.nist.gov/vuln/detail/${item.identifier}`, publishedAt: item.publishedAt, modifiedAt: item.modifiedAt, fetchedAt: response.fetchedAt, payload: raw });
      ingested += 1;
      if (wasUpdated) updated += 1;
    }
    offset += page.resultsPerPage;
    if (offset < total) await wait(headers.apiKey ? 700 : 6000);
  }
  await prisma.intelligenceCursor.upsert({ where: { workspaceId_provider: { workspaceId, provider: "NVD" } }, create: { workspaceId, provider: "NVD", cursor: end.toISOString(), lastSuccessAt: end }, update: { cursor: end.toISOString(), lastSuccessAt: end } });
  return { fetched, ingested, updated, cursor: end.toISOString() };
}

async function syncKev(workspaceId: string): Promise<{ fetched: number; ingested: number; updated: number; catalogVersion: string }> {
  const response = await fetchJson(new URL(INTELLIGENCE_SOURCE_URLS.CISA_KEV));
  const catalog = parseKevCatalog(response.data);
  const cveIds = catalog.vulnerabilities.map((item) => item.cveID.toUpperCase());
  if (catalog.count !== cveIds.length) throw new Error(`CISA KEV catalog count mismatch: declared ${catalog.count}, received ${cveIds.length}; prior KEV state was preserved`);
  await prisma.vulnerability.updateMany({ where: { workspaceId, cveId: { startsWith: "CVE-" }, source: { not: "synthetic-demo" } }, data: { kev: false, kevDateAdded: null, kevDueDate: null, kevRequiredAction: null, kevNotes: null } });
  let ingested = 0;
  let updated = 0;
  for (const item of catalog.vulnerabilities) {
    const vulnerability = await prisma.vulnerability.findUnique({ where: { workspaceId_cveId: { workspaceId, cveId: item.cveID.toUpperCase() } }, select: { id: true } });
    if (vulnerability) {
      await prisma.vulnerability.update({ where: { id: vulnerability.id }, data: { kev: true, kevDateAdded: isoDate(item.dateAdded), kevDueDate: item.dueDate ? isoDate(item.dueDate) : null, kevRequiredAction: item.requiredAction, kevNotes: item.notes ?? null } });
      updated += 1;
    }
    const wasUpdated = await saveIntelRecord({ workspaceId, vulnerabilityId: vulnerability?.id ?? null, provider: "CISA_KEV", externalId: item.cveID.toUpperCase(), title: item.vulnerabilityName, summary: item.shortDescription, sourceUrl: INTELLIGENCE_SOURCE_URLS.CISA_KEV, publishedAt: isoDate(item.dateAdded), modifiedAt: isoDate(catalog.dateReleased), fetchedAt: response.fetchedAt, payload: item });
    ingested += 1;
    if (wasUpdated) updated += 1;
  }
  await prisma.intelligenceCursor.upsert({ where: { workspaceId_provider: { workspaceId, provider: "CISA_KEV" } }, create: { workspaceId, provider: "CISA_KEV", cursor: catalog.catalogVersion, lastSuccessAt: response.fetchedAt }, update: { cursor: catalog.catalogVersion, lastSuccessAt: response.fetchedAt } });
  return { fetched: catalog.count || cveIds.length, ingested, updated, catalogVersion: catalog.catalogVersion };
}

async function syncEpss(workspaceId: string): Promise<{ fetched: number; ingested: number; updated: number }> {
  const vulnerabilities = await prisma.vulnerability.findMany({ where: { workspaceId, cveId: { startsWith: "CVE-" }, source: { not: "synthetic-demo" } }, select: { id: true, cveId: true } });
  if (!vulnerabilities.length) return { fetched: 0, ingested: 0, updated: 0 };
  const ids = vulnerabilities.map((item) => item.cveId);
  let fetched = 0;
  let ingested = 0;
  let updated = 0;
  for (let index = 0; index < ids.length; index += 40) {
    const batch = ids.slice(index, index + 40);
    const url = new URL(INTELLIGENCE_SOURCE_URLS.EPSS);
    url.searchParams.set("cve", batch.join(","));
    url.searchParams.set("scope", "time-series");
    url.searchParams.set("limit", "1000");
    let offset = 0;
    let total = Number.POSITIVE_INFINITY;
    const rows: ReturnType<typeof parseEpssResponse>["data"] = [];
    let fetchedAt = new Date();
    while (offset < total) {
      url.searchParams.set("offset", String(offset));
      const response = await fetchJson(url);
      fetchedAt = response.fetchedAt;
      const page = parseEpssResponse(response.data);
      total = page.total;
      fetched += page.data.length;
      rows.push(...page.data);
      offset += page.limit;
      if (!page.data.length || offset >= total) break;
    }
    const grouped = new Map<string, typeof rows>();
    for (const row of rows) grouped.set(row.cve, [...(grouped.get(row.cve) ?? []), row]);
    for (const [cveId, rows] of grouped) {
      const current = [...rows].sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""))[0];
      if (!current) continue;
      const vulnerability = vulnerabilities.find((item) => item.cveId === cveId);
      if (!vulnerability) continue;
      await prisma.vulnerability.update({ where: { id: vulnerability.id }, data: {
        epssScore: Number(current.epss), epssScoreRaw: current.epss,
        epssPercentile: Number(current.percentile), epssPercentileRaw: current.percentile,
        epssAsOf: isoDate(current.date),
        epssHistory: json(rows.map((row) => ({ date: row.date ?? null, epss: row.epss, percentile: row.percentile }))),
      } });
      for (const row of rows) {
        const sourceUrl = `${INTELLIGENCE_SOURCE_URLS.EPSS}?cve=${encodeURIComponent(cveId)}${row.date ? `&date=${encodeURIComponent(row.date)}` : ""}`;
        const wasUpdated = await saveIntelRecord({ workspaceId, vulnerabilityId: vulnerability.id, provider: "EPSS", externalId: `${cveId}:${row.date ?? "latest"}`, title: `${cveId} EPSS score`, summary: `EPSS probability ${row.epss}; percentile ${row.percentile}`, sourceUrl, publishedAt: isoDate(row.date), modifiedAt: isoDate(row.date), fetchedAt, payload: row });
        ingested += 1;
        if (wasUpdated) updated += 1;
      }
    }
  }
  return { fetched, ingested, updated };
}

async function syncOsv(workspaceId: string): Promise<{ fetched: number; ingested: number; updated: number; noInventory: boolean }> {
  const packages: Awaited<ReturnType<typeof prisma.assetPackage.findMany>> = [];
  let cursor: string | undefined;
  while (true) {
    const page = await prisma.assetPackage.findMany({ where: { workspaceId }, orderBy: { id: "asc" }, take: 200, ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}) });
    packages.push(...page);
    if (page.length < 200) break;
    cursor = page.at(-1)!.id;
  }
  if (!packages.length) return { fetched: 0, ingested: 0, updated: 0, noInventory: true };
  let fetched = 0;
  let ingested = 0;
  let updated = 0;
  for (let index = 0; index < packages.length; index += 4) {
    const batch = packages.slice(index, index + 4);
    const results = await Promise.all(batch.map(async (assetPackage) => {
      const url = new URL(INTELLIGENCE_SOURCE_URLS.OSV);
      const query = { package: { name: assetPackage.name, ecosystem: assetPackage.ecosystem }, version: assetPackage.version };
      const pages: Array<{ fetchedAt: Date; parsed: ReturnType<typeof osvQueryResponseSchema.parse>; normalized: ReturnType<typeof normalizeOsvResults> }> = [];
      let pageToken: string | undefined;
      let pageCount = 0;
      do {
        const response = await fetchJson(url, { method: "POST", body: { ...query, ...(pageToken ? { page_token: pageToken } : {}) } });
        const parsed = osvQueryResponseSchema.parse(response.data);
        pages.push({ fetchedAt: response.fetchedAt, parsed, normalized: normalizeOsvResults(response.data, assetPackage.name, assetPackage.ecosystem) });
        pageToken = parsed.next_page_token;
        pageCount += 1;
        if (pageCount > 100) throw new Error(`OSV pagination exceeded 100 pages for ${assetPackage.ecosystem}/${assetPackage.name}`);
      } while (pageToken);
      return { assetPackage, pages };
    }));
    for (const { pages } of results) {
      for (const { fetchedAt, parsed, normalized } of pages) {
        fetched += parsed.vulns.length;
        for (let i = 0; i < parsed.vulns.length; i += 1) {
          const raw = parsed.vulns[i];
          const normalizedItem = normalized[i];
          if (!normalizedItem) continue;
          const recordData = jsonRecord(raw);
          const externalId = typeof recordData.id === "string" ? recordData.id : normalizedItem.identifier;
          const vulnerabilityId = await upsertVulnerability(workspaceId, "OSV", normalizedItem, fetchedAt);
          const wasUpdated = await saveIntelRecord({ workspaceId, vulnerabilityId, provider: "OSV", externalId, title: normalizedItem.title, summary: normalizedItem.summary, sourceUrl: `https://osv.dev/vulnerability/${encodeURIComponent(externalId)}`, publishedAt: normalizedItem.publishedAt, modifiedAt: normalizedItem.modifiedAt, fetchedAt, payload: raw });
          if (vulnerabilityId) {
            const current = await prisma.vulnerability.findUnique({ where: { id: vulnerabilityId }, select: { fixedVersion: true } });
            await prisma.vulnerability.update({ where: { id: vulnerabilityId }, data: { ecosystem: normalizedItem.ecosystem, packageName: normalizedItem.packageName, affectedVersions: normalizedItem.affectedVersions, affectedRanges: json(normalizedItem.affectedRanges), ...(normalizedItem.fixedVersion && !current?.fixedVersion ? { fixedVersion: normalizedItem.fixedVersion } : {}) } });
          }
          ingested += 1;
          if (wasUpdated) updated += 1;
        }
      }
    }
  }
  return { fetched, ingested, updated, noInventory: false };
}

async function syncGithub(workspaceId: string): Promise<{ fetched: number; ingested: number; updated: number; cursor: string }> {
  const integrationSecret = await configuredSecret(workspaceId, "GITHUB");
  const token = integrationSecret || env.GITHUB_TOKEN;
  if (!token) throw new PendingCredentialsError("GitHub Security Advisories needs a token. Add it to Integrations → GitHub or set GITHUB_TOKEN.");
  const cursor = await prisma.intelligenceCursor.findUnique({ where: { workspaceId_provider: { workspaceId, provider: "GITHUB_SECURITY_ADVISORIES" } } });
  const start = cursor?.lastSuccessAt ?? new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
  let pageNumber = 1;
  let fetched = 0;
  let ingested = 0;
  let updated = 0;
  let latestUpdated = start;
  while (pageNumber <= 100) {
    const url = new URL(INTELLIGENCE_SOURCE_URLS.GITHUB_SECURITY_ADVISORIES);
    url.searchParams.set("per_page", "100");
    url.searchParams.set("page", String(pageNumber));
    url.searchParams.set("type", "reviewed");
    url.searchParams.set("updated", `>=${start.toISOString().slice(0, 10)}`);
    url.searchParams.set("sort", "updated");
    url.searchParams.set("direction", "asc");
    const response = await fetchJson(url, { headers: { accept: "application/vnd.github+json", authorization: `Bearer ${token}`, "X-GitHub-Api-Version": "2026-03-10" } });
    const advisories = ghsaPageSchema.parse(response.data);
    if (!advisories.length) break;
    const normalized = normalizeGhsaPage(advisories);
    fetched += advisories.length;
    for (let index = 0; index < advisories.length; index += 1) {
      const advisory = advisories[index]!;
      const item = normalized[index]!;
      const vulnerabilityId = await upsertVulnerability(workspaceId, "GITHUB_SECURITY_ADVISORIES", item, response.fetchedAt);
      const wasUpdated = await saveIntelRecord({ workspaceId, vulnerabilityId, provider: "GITHUB_SECURITY_ADVISORIES", externalId: advisory.ghsa_id, title: item.title, summary: item.summary, sourceUrl: advisory.html_url, publishedAt: item.publishedAt, modifiedAt: item.modifiedAt, fetchedAt: response.fetchedAt, payload: advisory });
      ingested += 1;
      if (wasUpdated) updated += 1;
      const updatedAt = isoDate(advisory.updated_at);
      if (updatedAt && updatedAt > latestUpdated) latestUpdated = updatedAt;
    }
    pageNumber += 1;
    if (advisories.length < 100) break;
    if (pageNumber > 100) throw new Error("GitHub advisory pagination exceeded 100 pages; incremental cursor was not advanced");
  }
  await prisma.intelligenceCursor.upsert({ where: { workspaceId_provider: { workspaceId, provider: "GITHUB_SECURITY_ADVISORIES" } }, create: { workspaceId, provider: "GITHUB_SECURITY_ADVISORIES", cursor: latestUpdated.toISOString(), lastSuccessAt: latestUpdated }, update: { cursor: latestUpdated.toISOString(), lastSuccessAt: latestUpdated } });
  return { fetched, ingested, updated, cursor: latestUpdated.toISOString() };
}

async function writeSystemAudit(workspaceId: string, provider: IntelligenceProvider, status: string, records: number, error: string | null) {
  await prisma.auditEvent.create({ data: {
    workspaceId,
    actorLabel: "SentinelOps intelligence worker",
    actorRole: "system",
    action: `intelligence.sync.${status.toLowerCase()}`,
    resourceType: "intelligence-sync",
    summary: `${provider} sync ${status.toLowerCase()}${records ? `; ${records} records ingested` : ""}${error ? `; ${error}` : ""}`,
    metadata: { provider, records, ...(error ? { error } : {}) },
    source: provider,
    environmentLabel: "live",
  } });
}

export async function runIntelligenceSync(input: { workspaceId: string; syncId: string; provider: IntelligenceProvider }): Promise<void> {
  const startedAt = new Date();
  await prisma.intelligenceSync.update({ where: { id: input.syncId, workspaceId: input.workspaceId }, data: { status: "RUNNING", startedAt, sourceUrl: INTELLIGENCE_SOURCE_URLS[input.provider], errorMessage: null } });
  try {
    let stats: { fetched: number; ingested: number; updated: number; cursor?: string; catalogVersion?: string; noInventory?: boolean };
    switch (input.provider) {
      case "NVD": stats = await syncNvd(input.workspaceId); break;
      case "CISA_KEV": stats = await syncKev(input.workspaceId); break;
      case "EPSS": stats = await syncEpss(input.workspaceId); break;
      case "OSV": stats = await syncOsv(input.workspaceId); break;
      case "GITHUB_SECURITY_ADVISORIES": stats = await syncGithub(input.workspaceId); break;
    }
    const completedAt = new Date();
    const metadata = { ...(stats.cursor ? { cursor: stats.cursor } : {}), ...(stats.catalogVersion ? { catalogVersion: stats.catalogVersion } : {}), ...(stats.noInventory ? { note: "No scanned package inventory is recorded yet; OSV will query package versions discovered by asset scans." } : {}) };
    await prisma.intelligenceSync.update({ where: { id: input.syncId, workspaceId: input.workspaceId }, data: { status: "COMPLETED", completedAt, durationMs: completedAt.getTime() - startedAt.getTime(), recordsFetched: stats.fetched, recordsIngested: stats.ingested, recordsUpdated: stats.updated, recordsSkipped: Math.max(0, stats.fetched - stats.ingested), metadata: json(metadata) } });
    await prisma.integration.upsert({ where: { workspaceId_provider: { workspaceId: input.workspaceId, provider: input.provider === "GITHUB_SECURITY_ADVISORIES" ? "GITHUB" : input.provider } }, create: { workspaceId: input.workspaceId, provider: input.provider === "GITHUB_SECURITY_ADVISORIES" ? "GITHUB" : input.provider, enabled: true, connectionStatus: "CONNECTED", config: {}, source: input.provider, environmentLabel: "live", lastCheckedAt: completedAt }, update: { enabled: true, connectionStatus: "CONNECTED", source: input.provider, environmentLabel: "live", lastCheckedAt: completedAt } });
    await writeSystemAudit(input.workspaceId, input.provider, "COMPLETED", stats.ingested, null);
  } catch (error) {
    const completedAt = new Date();
    const pendingCredentials = error instanceof PendingCredentialsError;
    const message = boundedMessage(error);
    await prisma.intelligenceSync.update({ where: { id: input.syncId, workspaceId: input.workspaceId }, data: { status: pendingCredentials ? "PENDING_CREDENTIALS" : "FAILED", completedAt, durationMs: completedAt.getTime() - startedAt.getTime(), errorMessage: message, errorDetails: json({ message, ...(error instanceof SourceHttpError && error.status ? { httpStatus: error.status } : {}) }) } });
    if (input.provider === "GITHUB_SECURITY_ADVISORIES") {
      await prisma.integration.upsert({ where: { workspaceId_provider: { workspaceId: input.workspaceId, provider: "GITHUB" } }, create: { workspaceId: input.workspaceId, provider: "GITHUB", enabled: false, connectionStatus: pendingCredentials ? "PENDING_CREDENTIALS" : "ERROR", config: {}, source: input.provider, environmentLabel: "live", lastCheckedAt: completedAt }, update: { connectionStatus: pendingCredentials ? "PENDING_CREDENTIALS" : "ERROR", source: input.provider, environmentLabel: "live", lastCheckedAt: completedAt } });
    }
    await writeSystemAudit(input.workspaceId, input.provider, pendingCredentials ? "PENDING_CREDENTIALS" : "FAILED", 0, message);
  }
}

export const sourceParsers = { normalizeNvdPage, normalizeGhsaPage, normalizeOsvResults, parseKevCatalog, parseEpssResponse, nvdPageSchema, ghsaPageSchema, osvQueryResponseSchema };
