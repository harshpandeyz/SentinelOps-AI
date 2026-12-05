import { describe, expect, it } from "vitest";
import { calculateContextualRisk } from "./index.js";

const baseline = {
  cvssScore: null,
  epssScore: null,
  kev: null,
  criticality: "MEDIUM",
  exposure: "UNKNOWN",
  environmentLabel: "production",
  reachability: "UNKNOWN",
  sourceProvenance: [],
} as const;

describe("contextual risk heuristic", () => {
  it("escalates KEV even when CVSS and EPSS are low", () => {
    const result = calculateContextualRisk({ ...baseline, cvssScore: 1, epssScore: 0.01, kev: true, reachability: "CONFIRMED_VULNERABLE" });
    expect(result.score).toBeGreaterThanOrEqual(80);
    expect(result.explanation).toContain("KEV membership");
  });

  it("keeps unknown reachability above the configured risk floor with missing EPSS visible", () => {
    const result = calculateContextualRisk({ ...baseline, reachability: "UNKNOWN" });
    expect(result.score).toBeGreaterThanOrEqual(45);
    expect(result.explanation).toContain("EPSS has not yet been ingested");
    expect(result.explanation).toContain("unknown is not treated as harmless");
  });

  it("distinguishes unreachable dependencies from confirmed vulnerable ones", () => {
    const unreachable = calculateContextualRisk({ ...baseline, cvssScore: 8, reachability: "UNREACHABLE", kev: false });
    const reachable = calculateContextualRisk({ ...baseline, cvssScore: 8, reachability: "CONFIRMED_VULNERABLE", kev: false });
    expect(unreachable.score).toBeLessThan(reachable.score);
    expect(unreachable.inputs.reachability).toBe("UNREACHABLE");
  });

  it("sets confirmed remediation to zero", () => {
    const result = calculateContextualRisk({ ...baseline, cvssScore: 10, epssScore: 1, kev: true, reachability: "CONFIRMED_REMEDIATED" });
    expect(result).toMatchObject({ score: 0, category: "INFO" });
  });
});
