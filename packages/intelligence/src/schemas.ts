import { z } from "zod";

const text = z.string().max(100_000);
const externalUrl = z.string().url().max(2048);

export const nvdPageSchema = z.object({
  totalResults: z.number().int().nonnegative(),
  startIndex: z.number().int().nonnegative(),
  resultsPerPage: z.number().int().positive(),
  vulnerabilities: z.array(z.object({
    cve: z.object({
      id: z.string().regex(/^CVE-\d{4}-\d{4,}$/i),
      descriptions: z.array(z.object({ lang: z.string().max(16), value: text }).passthrough()).optional().default([]),
      published: z.string().optional(),
      lastModified: z.string().optional(),
      metrics: z.record(z.string(), z.unknown()).optional(),
      references: z.array(z.object({ url: externalUrl, tags: z.array(z.string()).optional() }).passthrough()).optional().default([]),
      configurations: z.unknown().optional(),
    }).passthrough(),
  }).passthrough()),
}).passthrough();

export const kevCatalogSchema = z.object({
  catalogVersion: z.string().max(64),
  dateReleased: z.string().datetime({ offset: true }),
  count: z.number().int().nonnegative(),
  vulnerabilities: z.array(z.object({
    cveID: z.string().regex(/^CVE-\d{4}-\d{4,}$/i),
    vendorProject: text,
    product: text,
    vulnerabilityName: text,
    dateAdded: z.string().date(),
    shortDescription: text,
    requiredAction: text,
    dueDate: z.string().date().optional(),
    knownRansomwareCampaignUse: z.enum(["Known", "Unknown"]).optional(),
    notes: text.optional(),
  }).passthrough()),
}).passthrough();

export const epssResponseSchema = z.object({
  status: z.string(),
  total: z.number().int().nonnegative(),
  offset: z.number().int().nonnegative(),
  limit: z.number().int().positive(),
  data: z.array(z.object({
    cve: z.string().regex(/^CVE-\d{4}-\d{4,}$/i),
    epss: z.string().regex(/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/),
    percentile: z.string().regex(/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/),
    date: z.string().date().optional(),
  }).passthrough()),
}).passthrough();

export const osvRecordSchema = z.object({
  id: z.string().min(1).max(200),
  summary: text.optional().default(""),
  details: text.optional().default(""),
  published: z.string().optional(),
  modified: z.string().optional(),
  aliases: z.array(z.string().max(200)).optional().default([]),
  references: z.array(z.object({ type: z.string().optional(), url: externalUrl }).passthrough()).optional().default([]),
  affected: z.array(z.object({
    package: z.object({ ecosystem: z.string().min(1).max(128), name: z.string().min(1).max(512), purl: z.string().optional() }).passthrough(),
    ranges: z.array(z.unknown()).optional().default([]),
    versions: z.array(z.string().max(256)).optional().default([]),
    ecosystem_specific: z.unknown().optional(),
    database_specific: z.unknown().optional(),
  }).passthrough()).optional().default([]),
  severity: z.array(z.unknown()).optional().default([]),
  database_specific: z.unknown().optional(),
}).passthrough();

export const osvQueryResponseSchema = z.object({ vulns: z.array(z.unknown()).optional().default([]), next_page_token: z.string().max(4096).optional() }).passthrough();

export const ghsaAdvisorySchema = z.object({
  ghsa_id: z.string().regex(/^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/i),
  cve_id: z.string().regex(/^CVE-\d{4}-\d{4,}$/i).nullable().optional(),
  summary: text,
  description: text.optional().default(""),
  severity: z.enum(["unknown", "low", "medium", "high", "critical"]).optional().default("unknown"),
  published_at: z.string().optional(),
  updated_at: z.string().optional(),
  html_url: externalUrl,
  vulnerabilities: z.array(z.object({
    package: z.object({ ecosystem: z.string().max(128), name: z.string().max(512) }).passthrough(),
    vulnerable_version_range: z.string().max(2048).optional(),
    first_patched_version: z.union([z.string().max(256), z.object({ identifier: z.string().max(256) })]).nullable().optional(),
  }).passthrough()).optional().default([]),
  references: z.union([z.array(externalUrl), z.array(z.object({ url: externalUrl }).passthrough())]).optional().default([]),
  cvss: z.object({ score: z.number().min(0).max(10).optional(), vector_string: z.string().max(1024).optional() }).nullable().optional(),
}).passthrough();

export const ghsaPageSchema = z.array(ghsaAdvisorySchema);

export const normalizedFindingSchema = z.object({
  identifier: z.string().min(1).max(200),
  title: text,
  summary: text,
  severity: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
  cvssScore: z.number().min(0).max(10).nullable(),
  cvssVector: z.string().max(1024).nullable(),
  ecosystem: z.string().max(128),
  packageName: z.string().max(512),
  affectedVersions: z.string().max(4096),
  fixedVersion: z.string().max(256).nullable(),
  affectedRanges: z.array(z.unknown()),
  references: z.array(z.string().url()),
  publishedAt: z.date().nullable(),
  modifiedAt: z.date().nullable(),
}).strict();

export type NormalizedAdvisory = z.infer<typeof normalizedFindingSchema>;
