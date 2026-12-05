import { isoDate, jsonArray, jsonRecord } from "./http.js";
import { epssResponseSchema, ghsaPageSchema, kevCatalogSchema, normalizedFindingSchema, nvdPageSchema, osvQueryResponseSchema, osvRecordSchema, type NormalizedAdvisory } from "./schemas.js";

function severityFromScore(score: number | null, source?: string): NormalizedAdvisory["severity"] {
  const normalized = source?.toUpperCase();
  if (normalized && ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(normalized)) return normalized as NormalizedAdvisory["severity"];
  if (score === null || score <= 0) return "INFO";
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  return "LOW";
}

function extractCvss(metrics: unknown): { score: number | null; vector: string | null; severity: NormalizedAdvisory["severity"] } {
  const record = jsonRecord(metrics);
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const first = jsonArray(record[key])[0];
    const metric = jsonRecord(first);
    const cvss = jsonRecord(metric.cvssData);
    const score = typeof cvss.baseScore === "number" ? cvss.baseScore : null;
    const vector = typeof cvss.vectorString === "string" ? cvss.vectorString : null;
    const severity = typeof metric.baseSeverity === "string" ? metric.baseSeverity : typeof cvss.baseSeverity === "string" ? cvss.baseSeverity : undefined;
    if (score !== null || vector !== null || severity) return { score, vector, severity: severityFromScore(score, severity) };
  }
  return { score: null, vector: null, severity: "INFO" };
}

function collectCpeMatches(value: unknown, out: Record<string, unknown>[] = []): Record<string, unknown>[] {
  if (Array.isArray(value)) { for (const item of value) collectCpeMatches(item, out); return out; }
  if (!value || typeof value !== "object") return out;
  const record = value as Record<string, unknown>;
  for (const match of jsonArray(record.cpeMatch)) out.push(jsonRecord(match));
  for (const [key, child] of Object.entries(record)) if (key !== "cpeMatch") collectCpeMatches(child, out);
  return out;
}

function nvdRanges(configuration: unknown): unknown[] {
  return collectCpeMatches(configuration).filter((match) => match.vulnerable === true).map((match) => ({
    source: "NVD CPE",
    criteria: typeof match.criteria === "string" ? match.criteria : null,
    versionStartIncluding: typeof match.versionStartIncluding === "string" ? match.versionStartIncluding : null,
    versionStartExcluding: typeof match.versionStartExcluding === "string" ? match.versionStartExcluding : null,
    versionEndIncluding: typeof match.versionEndIncluding === "string" ? match.versionEndIncluding : null,
    versionEndExcluding: typeof match.versionEndExcluding === "string" ? match.versionEndExcluding : null,
  }));
}

function descriptionOf(descriptions: Array<{ lang: string; value: string }>): string {
  return descriptions.find((description) => description.lang.toLowerCase() === "en")?.value ?? descriptions[0]?.value ?? "";
}

export function normalizeNvdPage(raw: unknown): NormalizedAdvisory[] {
  const page = nvdPageSchema.parse(raw);
  return page.vulnerabilities.map(({ cve }) => {
    const cvss = extractCvss(cve.metrics);
    const refs = cve.references.map((ref) => ref.url);
    const ranges = nvdRanges(cve.configurations);
    const title = cve.id;
    return normalizedFindingSchema.parse({
      identifier: cve.id.toUpperCase(),
      title,
      summary: descriptionOf(cve.descriptions),
      severity: cvss.severity,
      cvssScore: cvss.score,
      cvssVector: cvss.vector,
      ecosystem: ranges.length ? "CPE" : "unknown",
      packageName: ranges.length ? String(jsonRecord(ranges[0]).criteria ?? "unknown") : "unknown",
      affectedVersions: ranges.length ? "See NVD affected CPE version ranges" : "unknown",
      fixedVersion: null,
      affectedRanges: ranges,
      references: refs,
      publishedAt: isoDate(cve.published),
      modifiedAt: isoDate(cve.lastModified),
    });
  });
}

export function parseKevCatalog(raw: unknown) {
  return kevCatalogSchema.parse(raw);
}

export function parseEpssResponse(raw: unknown) {
  return epssResponseSchema.parse(raw);
}

function affectedRangeStrings(ranges: unknown[], versions: string[]): string {
  const parts = ranges.flatMap((range) => {
    const record = jsonRecord(range);
    const events = jsonArray(record.events).map((event) => jsonRecord(event));
    const introduced = events.find((event) => typeof event.introduced === "string")?.introduced;
    const fixed = events.find((event) => typeof event.fixed === "string")?.fixed;
    return [introduced || fixed ? `${String(introduced ?? "*")} to ${String(fixed ?? "affected")}` : ""];
  }).filter(Boolean);
  return [...parts, ...versions].join(", ") || "unknown";
}

export function normalizeOsvResults(raw: unknown, packageName: string, ecosystem: string): NormalizedAdvisory[] {
  const response = osvQueryResponseSchema.parse(raw);
  return response.vulns.map((rawRecord) => {
    const record = osvRecordSchema.parse(rawRecord);
    const match = record.affected.find((affected) => affected.package.name.toLowerCase() === packageName.toLowerCase() && affected.package.ecosystem.toLowerCase() === ecosystem.toLowerCase()) ?? record.affected[0];
    const aliases = record.aliases;
    const cveId = aliases.find((alias) => /^CVE-\d{4}-\d{4,}$/i.test(alias));
    const ranges = match?.ranges ?? [];
    const versions = match?.versions ?? [];
    const databaseSpecific = jsonRecord(record.database_specific);
    const severityText = typeof databaseSpecific.severity === "string" ? databaseSpecific.severity.toUpperCase() : undefined;
    const severity = severityFromScore(null, severityText);
    const fixedVersion = ranges.flatMap((range) => jsonArray(jsonRecord(range).events).map((event) => jsonRecord(event))).find((event) => typeof event.fixed === "string")?.fixed;
    return normalizedFindingSchema.parse({
      identifier: cveId ?? record.id,
      title: record.summary || cveId || record.id,
      summary: record.details || record.summary,
      severity,
      cvssScore: null,
      cvssVector: null,
      ecosystem: match?.package.ecosystem ?? ecosystem,
      packageName: match?.package.name ?? packageName,
      affectedVersions: affectedRangeStrings(ranges, versions),
      fixedVersion: typeof fixedVersion === "string" ? fixedVersion : null,
      affectedRanges: ranges,
      references: record.references.map((reference) => reference.url),
      publishedAt: isoDate(record.published),
      modifiedAt: isoDate(record.modified),
    });
  });
}

export function normalizeGhsaPage(raw: unknown): NormalizedAdvisory[] {
  const advisories = ghsaPageSchema.parse(raw);
  return advisories.map((advisory) => {
    const firstPackage = advisory.vulnerabilities[0];
    const firstPatchedVersion = firstPackage?.first_patched_version;
    const fixedVersion = typeof firstPatchedVersion === "string" ? firstPatchedVersion : firstPatchedVersion?.identifier ?? null;
    const severity = severityFromScore(advisory.cvss?.score ?? null, advisory.severity);
    return normalizedFindingSchema.parse({
      identifier: advisory.cve_id ?? advisory.ghsa_id,
      title: advisory.summary || advisory.ghsa_id,
      summary: advisory.description,
      severity,
      cvssScore: advisory.cvss?.score ?? null,
      cvssVector: advisory.cvss?.vector_string ?? null,
      ecosystem: firstPackage?.package.ecosystem ?? "unknown",
      packageName: firstPackage?.package.name ?? "unknown",
      affectedVersions: firstPackage?.vulnerable_version_range ?? "unknown",
      fixedVersion,
      affectedRanges: advisory.vulnerabilities.map((item) => ({ package: item.package, vulnerableVersionRange: item.vulnerable_version_range ?? null, fixedVersion: typeof item.first_patched_version === "string" ? item.first_patched_version : item.first_patched_version?.identifier ?? null })),
      references: [advisory.html_url, ...advisory.references.map((reference) => typeof reference === "string" ? reference : reference.url)],
      publishedAt: isoDate(advisory.published_at),
      modifiedAt: isoDate(advisory.updated_at),
    });
  });
}
