# Evaluation framework

`evaluation/scenarios/` contains the 15 scenario definitions; `evaluation/datasets/` holds explicitly synthetic inputs. `POST /api/evaluations` queues a real worker job. The worker runs applicable operations and stores expected result, actual result, pass/fail/skipped outcome, reason, timing, evidence, tool traces, source, and environment on `EvaluationResult` rows associated with an `EvaluationRun`.

Metrics are calculated from the run's stored results: precision, recall where ground truth is available, false-positive rate, scan-based detection latency, finding-to-verified-ticket MTTR, agent completion, tool success/failure, verification success, human approval frequency, and scenario counts. A metric with no denominator is stored with a null value and rendered as “No data.” Current MTTD is the elapsed time from scan start to the first persisted finding; MTTR is first finding observation to verified ticket completion. These definitions are included with each metric row.

Unavailable binaries, absent credentials, absent local labs, and scenarios requiring a real failed remediation execution are recorded as `SKIPPED` with the exact reason. Evaluation reports contain actual stored records and can be downloaded from the Evaluation Center or `/api/evaluations/:id/report`.
