# Threat model

This document describes the implemented local application, not a target-state design.

## Assets

- Workspace vulnerability, asset, scan, finding, investigation, approval, evaluation, and audit records.
- User passwords, browser sessions, integration secrets, and environment configuration.
- Registered scan targets and scanner reports.
- Queue jobs, agent checkpoints, tool events, and risk assessments.

## Trust boundaries

1. Browser to API: authenticated cookie session, same-site CSRF cookie/header, origin validation, input schemas, role checks, rate limit, and request IDs.
2. Workspace to workspace: workspace identity comes from the server-side membership. Tenant-owned lookups include that workspace ID.
3. API to worker: Zod-validated queue payloads contain record identifiers and workspace IDs; worker reloads and scopes records before acting.
4. Worker to scanner: executable names are fixed per adapter, arguments are arrays, targets must be registered and authorized, paths are resolved under configured roots, symlinks are rejected, and execution is time/output/resource bounded.
5. Worker to intelligence sources: network payloads are untrusted; each adapter validates payload shape, records provenance, retries boundedly, and persists source failures.
6. Agent to tools: each agent has an allowlist, each call has a strict Zod schema, execution has a timeout, and calls/results/transitions are persisted. LLM text cannot select arbitrary processes or bypass the allowlist.
7. Human approval: the requester cannot approve their own action. Approval roles are checked server-side; decisions are audited before the workflow resumes.

## Implemented mitigations

- Argon2id password hashing; opaque random HttpOnly session cookies; only session hashes are stored.
- CSRF token validation on unsafe methods, strict same-site cookies, allowed CORS origin, Helmet defaults, a 300 requests/minute global API limit, and a separate 8 attempts/15 minutes login limit.
- AES-256-GCM encrypted integration secret storage; secret values are write-only and redacted from returned config.
- Workspace-scoped queries, role-based authorization, audit events with actor and timestamp, request IDs, structured errors, and Zod validation.
- Semgrep/Trivy/OSV-Scanner/ZAP/Gitleaks adapters report unavailable state rather than inventing results when binaries are absent. ZAP accepts only the configured local lab URL.
- Scanner output is sanitized and persisted as evidence. Prompt-injection fixture content is rejected by the agent tool allowlist.
- Docker images use non-root runtime users. Optional Juice Shop and DVWA ports bind to localhost and require the `lab` profile.
- CI has read-only repository permissions and no deployment job. No CI workflow was triggered during local work.

## Residual risk and unverified controls

- No production penetration test, independent code review, or hosted deployment was performed.
- `pnpm audit` reports 9 dependency advisories (7 moderate, 2 high); affected packages and paths are recorded in `FINAL_STATUS.md`.
- Trivy, OSV-Scanner, ZAP, and Gitleaks are unavailable in the host environment. Semgrep is installed under `~/.local/bin` and requires that directory on `PATH`.
- GHSA sync needs a GitHub token, OSV package queries need scanner-produced inventory, and natural-language analysis needs an LLM provider configuration.
- LLM credentials are not configured. If enabled later, provider behavior and prompt-injection resistance need separate validation; no LLM is required for deterministic scanning or risk calculations.
- Local Compose defaults include development credentials. They are for isolated development only and must not be reused outside that context.
- Docker Compose build and service health were verified locally, including readiness failure when PostgreSQL was stopped and recovery after it was restarted.
