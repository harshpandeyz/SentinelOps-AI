import { riskScoringConfig } from "@sentinel/config";
import { z } from "zod";

export const riskInputSchema = z.object({
  cvssScore: z.number().min(0).max(10).nullable(),
  epssScore: z.number().min(0).max(1).nullable(),
  kev: z.boolean().nullable(),
  criticality: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
  exposure: z.enum(["INTERNET", "INTERNAL", "RESTRICTED", "UNKNOWN"]),
  environmentLabel: z.string().min(1).max(80),
  reachability: z.enum(["CONFIRMED_VULNERABLE", "POTENTIAL", "UNREACHABLE", "UNKNOWN", "CONFIRMED_REMEDIATED"]),
  sourceProvenance: z.array(z.object({ source: z.string(), sourceUrl: z.string().url(), fetchedAt: z.union([z.date(), z.string()]), ingestedAt: z.union([z.date(), z.string()]) }).strict()),
}).strict();

export type RiskInput = z.infer<typeof riskInputSchema>;
export type RiskResult = {
  score: number;
  category: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  inputs: RiskInput;
  explanation: string;
  formula: string;
};

export const riskFormula = "SentinelOps custom heuristic v1: clamp(CVSS×weight + EPSS×weight + asset criticality + exposure + environment + reachability adjustment, 0, 100), then apply explicit KEV and unknown-reachability floors";

function categoryFor(score: number): RiskResult["category"] {
  if (score >= riskScoringConfig.thresholds.critical) return "CRITICAL";
  if (score >= riskScoringConfig.thresholds.high) return "HIGH";
  if (score >= riskScoringConfig.thresholds.medium) return "MEDIUM";
  if (score > 0) return "LOW";
  return "INFO";
}

export function calculateContextualRisk(raw: unknown): RiskResult {
  const input = riskInputSchema.parse(raw);
  if (input.reachability === "CONFIRMED_REMEDIATED") {
    return { score: 0, category: "INFO", inputs: input, explanation: "Remediation is confirmed. Risk is zero until a new finding is observed.", formula: riskFormula };
  }

  const cvss = (input.cvssScore ?? 0) * riskScoringConfig.cvssWeight;
  const epss = (input.epssScore ?? 0) * riskScoringConfig.epssWeight;
  const criticality = riskScoringConfig.criticality[input.criticality];
  const exposure = riskScoringConfig.exposure[input.exposure];
  const environment = riskScoringConfig.environment[input.environmentLabel.toLowerCase()] ?? riskScoringConfig.environment.unknown ?? 0;
  const reachability = riskScoringConfig.reachabilityAdjustment[input.reachability];
  let score = Math.min(100, Math.max(0, cvss + epss + criticality + exposure + environment + reachability));
  const escalations: string[] = [];
  if (input.kev === true && score < riskScoringConfig.thresholds.kevFloor) {
    score = riskScoringConfig.thresholds.kevFloor;
    escalations.push(`CISA KEV membership applies the configured minimum score of ${riskScoringConfig.thresholds.kevFloor}.`);
  }
  if (input.reachability === "UNKNOWN" && score < riskScoringConfig.thresholds.unknownReachabilityFloor) {
    score = riskScoringConfig.thresholds.unknownReachabilityFloor;
    escalations.push(`Unknown reachability applies the configured risk floor of ${riskScoringConfig.thresholds.unknownReachabilityFloor}; unknown is not treated as harmless.`);
  }
  const explanation = [
    `Custom score ${score.toFixed(1)} from CVSS ${input.cvssScore === null ? "not available (zero contribution)" : input.cvssScore}, EPSS ${input.epssScore === null ? "not available (zero contribution)" : input.epssScore}, ${input.criticality.toLowerCase()} asset criticality, ${input.exposure.toLowerCase()} exposure, ${input.environmentLabel} environment, and ${input.reachability.toLowerCase().replaceAll("_", " ")} reachability.`,
    ...(input.kev === null ? ["KEV status is unknown."] : input.kev ? ["This vulnerability is listed in CISA KEV."] : ["This vulnerability was not present in the latest successfully ingested CISA KEV catalog."]),
    ...(input.epssScore === null ? ["EPSS has not yet been ingested for this vulnerability."] : []),
    ...escalations,
    "This is a SentinelOps custom heuristic, not an official CVSS, EPSS, or industry-standard score.",
  ].join(" ");
  return { score: Math.round(score * 10) / 10, category: categoryFor(score), inputs: input, explanation, formula: riskFormula };
}
