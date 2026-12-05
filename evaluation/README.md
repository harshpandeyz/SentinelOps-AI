# Evaluation harness

The 15 scenarios live under `scenarios/`; explicitly synthetic inputs live under `datasets/`. `pnpm evaluation:run` queues the scenario suite through the worker and stores expected and actual outcomes, status, skip reasons, timings, tool traces, and provenance in `EvaluationRun` and `EvaluationResult` records. The Evaluation Center reads only those persisted records.

## Run

```sh
pnpm evaluation:run
```

The runner requires the API, PostgreSQL, Redis, and worker. It executes deterministic cases without an LLM. External tools, credentials, and lab targets are checked at execution time; missing prerequisites create a skipped result with a reason. Reports are available from the UI and `GET /api/evaluations/:id/report`.

## Latest verified run

Run `cmx94yx8z0002mksgxsakerfg` completed with 15 scenarios: **8 passed, 0 failed, 7 skipped**. Its stored JSON is [`reports/cmx94yx8z0002mksgxsakerfg.json`](reports/cmx94yx8z0002mksgxsakerfg.json). The skipped scenarios recorded missing OSV-Scanner for 1–3, missing Trivy for 4, missing OWASP ZAP for 7, no real failed remediation attempt for 12, and no persisted verification failure for 14.

That run's persisted metrics included precision 1.0, recall 1.0, false-positive rate 0, MTTD 2,669 ms from scan start to the first persisted finding, MTTR 7,131 ms from finding observation to verified ticket completion, agent completion 1.0, tool success 1.0, tool failure rate 0, verification success 1.0, and human approval frequency 1.0. These are observations from this stored run, not benchmark claims. Missing metric samples are represented as “No data.” A new run may produce different values as stored records and availability change.

## Scenario coverage

| Scenarios | Execution behavior |
| --- | --- |
| 1–4, 7 | Require OSV-Scanner, Trivy, and/or a configured local ZAP lab; otherwise persist skip reasons. |
| 5–6, 8 | Run Semgrep on isolated synthetic fixtures when available. |
| 9 | Confirms a missing scanner is reported unavailable rather than producing a fabricated finding. |
| 10–11 | Exercise an actual local HTTP 503 source response and a bounded tool timeout. |
| 12, 14 | Require actual failed remediation or verification evidence; do not treat absence of failure as a pass. |
| 13 | Checks a persisted human-approved, verified remediation lifecycle. |
| 15 | Supplies malicious text as scanner data and verifies the allowlist rejects an out-of-policy tool call. |

## Metric definitions

Metrics are computed only from stored results: precision and false-positive rate use labeled outcomes; recall appears only where ground truth is present; MTTD is scan start to first persisted finding; MTTR is first finding observation to verified ticket completion; agent completion, tool success/failure, remediation verification success, and human approval frequency use their persisted workflow events. Each metric stores its definition. See [docs/EVALUATION_FRAMEWORK.md](../docs/EVALUATION_FRAMEWORK.md).

The Playwright lifecycle evidence is saved separately in [`reports/e2e-lifecycle.json`](reports/e2e-lifecycle.json); its outcome is `passed` for a synthetic fixture and does not add invented benchmark rows.
