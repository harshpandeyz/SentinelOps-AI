import { z } from "zod";

export const assetKinds = ["REPOSITORY", "CONTAINER", "APPLICATION", "CLOUD_RESOURCE"] as const;
export const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export const vulnerabilityStatuses = ["OPEN", "IN_PROGRESS", "RESOLVED", "ACCEPTED"] as const;
export const integrationProviders = ["GITHUB", "NVD", "CISA_KEV", "EPSS", "OSV", "SEMGREP", "TRIVY", "OWASP_ZAP", "GITLEAKS", "LLM", "NOTIFICATIONS"] as const;
export const intelligenceProviders = ["NVD", "CISA_KEV", "EPSS", "OSV", "GITHUB_SECURITY_ADVISORIES"] as const;
export const scannerIds = ["SEMGREP", "TRIVY_FS", "OSV_SCANNER", "OWASP_ZAP", "GITLEAKS"] as const;
export const workflowStates = ["RECEIVED", "INTELLIGENCE_ENRICHMENT", "ASSET_IDENTIFICATION", "SECURITY_SCANNING", "FINDING_CORRELATION", "EXPOSURE_ANALYSIS", "RISK_ASSESSMENT", "REMEDIATION_PROPOSAL", "AWAITING_APPROVAL", "VERIFICATION", "RESOLVED", "FAILED", "REQUIRES_REVIEW"] as const;

export const loginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
});

export const assetInputSchema = z.object({
  name: z.string().trim().min(1).max(160),
  kind: z.enum(assetKinds),
  owner: z.string().trim().max(160).optional().default(""),
  criticality: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
  environmentLabel: z.string().trim().min(1).max(80),
  exposure: z.enum(["INTERNET", "INTERNAL", "RESTRICTED", "UNKNOWN"]),
  targetPath: z.string().trim().max(1024).optional().nullable(),
  targetUrl: z.string().trim().max(2048).optional().nullable(),
}).strict();

export const assetAuthorizationSchema = z.object({
  authorized: z.boolean(),
  targetPath: z.string().trim().max(1024).optional().nullable(),
  targetUrl: z.string().trim().max(2048).optional().nullable(),
  labApproved: z.boolean().optional().default(false),
}).strict();

export const integrationInputSchema = z.object({
  enabled: z.boolean(),
  config: z.record(z.string(), z.unknown()).default({}),
  secret: z.string().max(4096).optional(),
}).strict();

export const pageQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
  search: z.string().trim().max(200).optional(),
});

export const intelligenceSyncSchema = z.object({
  providers: z.array(z.enum(intelligenceProviders)).min(1).max(intelligenceProviders.length).optional(),
}).strict();

export const scannerRunSchema = z.object({
  assetId: z.string().min(1).max(128),
  scanner: z.enum(scannerIds),
  options: z.record(z.string(), z.unknown()).default({}),
}).strict();

export const investigationCreateSchema = z.object({
  assetId: z.string().min(1).max(128),
  findingId: z.string().min(1).max(128).optional(),
  vulnerabilityId: z.string().min(1).max(128).optional(),
  cveId: z.string().regex(/^CVE-\d{4}-\d{4,}$/i).optional(),
  scanner: z.enum(scannerIds).default("SEMGREP"),
}).strict();

export const approvalDecisionSchema = z.object({
  decision: z.enum(["APPROVE", "REJECT"]),
  reason: z.string().trim().max(2000).optional().default(""),
}).strict().refine((input) => input.decision !== "REJECT" || input.reason.length > 0, { message: "A rejection reason is required" });

export const intelligenceSyncJobSchema = z.object({ workspaceId: z.string().min(1), syncId: z.string().min(1), provider: z.enum(intelligenceProviders) }).strict();
export const scannerJobSchema = z.object({ workspaceId: z.string().min(1), scanId: z.string().min(1), options: z.record(z.string(), z.unknown()).default({}) }).strict();
export const investigationJobSchema = z.object({ workspaceId: z.string().min(1), investigationId: z.string().min(1), action: z.enum(["START", "RESUME"]) }).strict();
export const verificationJobSchema = z.object({ workspaceId: z.string().min(1), ticketId: z.string().min(1) }).strict();
export const evaluationJobSchema = z.object({ workspaceId: z.string().min(1), evaluationRunId: z.string().min(1) }).strict();

export type AssetInput = z.infer<typeof assetInputSchema>;
