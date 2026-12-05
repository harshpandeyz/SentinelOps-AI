import { describe, expect, it } from "vitest";
import { evaluationMetricRows } from "./index.js";

describe("evaluation metric calculations", () => {
  it("computes detection metrics only from executed scenarios with ground truth", () => {
    const rows = evaluationMetricRows([
      { scenario: { id: "05-insecure-code-pattern", title: "positive", category: "sast", description: "", dataset: null }, outcome: "PASSED", expected: true, actual: true, durationMs: 5, details: { groundTruth: true, detected: true, detectionLatencyMs: 5 } },
      { scenario: { id: "08-false-positive-control", title: "negative", category: "sast", description: "", dataset: null }, outcome: "PASSED", expected: false, actual: false, durationMs: 3, details: { groundTruth: false, detected: false } },
      { scenario: { id: "01-known-vulnerable-dependency", title: "skipped", category: "sca", description: "", dataset: null }, outcome: "SKIPPED", expected: true, actual: null, durationMs: 1, details: { groundTruth: null } },
    ]);
    expect(rows.find((row) => row.metric === "precision")?.value).toBe(1);
    expect(rows.find((row) => row.metric === "recall")?.value).toBe(1);
    expect(rows.find((row) => row.metric === "false_positive_rate")?.value).toBe(0);
  });

  it("returns no data for metrics without execution samples", () => {
    const rows = evaluationMetricRows([]);
    expect(rows.find((row) => row.metric === "precision")?.value).toBeNull();
    expect(rows.find((row) => row.metric === "recall")?.value).toBeNull();
    expect(rows.find((row) => row.metric === "mttd_ms")?.value).toBeNull();
    expect(rows.find((row) => row.metric === "mttr_ms")?.value).toBeNull();
  });
});
