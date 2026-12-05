# SentinelOps AI build plan

## Prompt 1: foundation — implemented

- Create the pnpm workspace, shared packages, environment template, and local PostgreSQL/Redis setup.
- Add tenant-scoped relational schema, migrations, synthetic seed records, secure sessions, roles, audit history, and the core REST API.
- Build the responsive console for assets, vulnerabilities, integrations, audit, and the command center.

## Prompt 2: core engine — implemented with availability limits

- Add NVD, CISA KEV, EPSS, OSV, and credential-gated GHSA adapters with provenance and persisted sync history.
- Add authorized Semgrep, Trivy, OSV-Scanner, ZAP, and Gitleaks adapter boundaries; scan reports and findings remain labeled by their source and environment.
- Add contextual risk assessments, persisted LangGraph workflows, allowlisted tools, human approval, and post-approval verification.

## Prompt 3: evaluation and delivery — implemented and locally verified

- Implement all 15 persisted scenarios; the verified run completed with 8 passed, 0 failed, and 7 skipped for recorded missing tools or failure evidence.
- Derive metrics from stored evaluation results; expose evaluation history, scenario outcomes, and downloadable reports.
- Add multi-stage non-root Docker images, local Compose services, optional localhost-only labs, API/worker OpenTelemetry, and non-deploying CI checks.
- Run the real browser lifecycle, WCAG 2.1 AA accessibility checks on all ten screens, responsive checks at 390/768/1440, and capture five screenshots from the running application.
- Complete architecture, security, setup, API, scanner, intelligence, risk, agent, evaluation, troubleshooting, and handoff documents.

## Explicit limits

No automatic repository writes, commits, pushes, merges, pull requests, releases, or deployments. Agents do not receive unrestricted shell access. Seed records and fixtures are synthetic. Missing credentials, unavailable scanners, and unevaluated cases remain visible as unavailable or skipped.
