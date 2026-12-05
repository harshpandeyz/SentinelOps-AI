# SentinelOps contextual risk score

This is a **SentinelOps custom heuristic**. It is not an official CVSS score, EPSS probability, or industry-standard risk score. The raw evidence and inputs are stored separately from the computed assessment so each result can be reviewed and recalculated.

## Formula

```text
base = CVSS × cvssWeight
     + EPSS × epssWeight
     + asset criticality weight
     + network exposure weight
     + environment weight
     + reachability adjustment
score = clamp(base, 0, 100)
```

The checked-in defaults are `cvssWeight=5`, `epssWeight=25`, criticality weights `15/12/8/4`, exposure weights `10/6/2/5`, production/staging/development weights `5/3/1`, and reachability adjustments `+10/+4/-20/0/-100` for confirmed vulnerable, potential, unreachable, unknown, and confirmed remediated respectively. Unknown environment uses the configured `unknown=5` default.

Two explicit rules run after the formula:

- If CISA KEV is true, the score is raised to at least 80.
- If reachability is unknown, the score is raised to at least 45. Unknown is not treated as harmless.
- Confirmed remediation sets the score to 0 and category `INFO` until a new finding is observed.

Thresholds are `CRITICAL >= 80`, `HIGH >= 60`, `MEDIUM >= 30`, `LOW > 0`, and `INFO = 0`. `RISK_SCORING_CONFIG` can override the checked-in defaults with a Zod-validated JSON object; see `.env.example`.

## Missing data and provenance

Missing CVSS or EPSS contributes zero to the arithmetic but remains `null` in stored inputs and is called out in the explanation. KEV `null` means unknown; it is distinct from false, which is written only after a successful full catalog sync. Every assessment stores the raw values, explanation, formula label, source provenance, timestamp, source, and environment label.

Reachability states are `CONFIRMED_VULNERABLE`, `POTENTIAL`, `UNREACHABLE`, `UNKNOWN`, and `CONFIRMED_REMEDIATED`; scanner observations and analyst decisions retain these distinctions.
