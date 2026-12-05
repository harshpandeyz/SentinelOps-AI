# Security policy

SentinelOps AI is an early local development project. Do not use it as a production security control without independent review and deployment hardening.

## Reporting

For a suspected vulnerability, contact the repository maintainer privately and include the affected component, reproduction steps, and impact. Do not include real secrets, production data, or public exploit details in an issue.

## Security design

Authentication, workspace isolation, role enforcement, audit logging, CSRF checks, rate limiting, write-only integration secrets, authorized scan targets, and approval controls are implemented in the API. See [THREAT_MODEL.md](THREAT_MODEL.md) for actual trust boundaries and residual risks.

## Safe local use

- Keep `.env` local and rotate the development credentials before sharing a machine.
- Scan only registered and explicitly authorized targets under `SCAN_ALLOWED_ROOTS`.
- Use only inert synthetic credentials and the explicitly approved local DAST lab.
- Never configure a real repository write token. GitHub discovery is read-only; agents do not commit, push, merge, or deploy.
- Review `pnpm audit` output and scanner availability locally; unavailable tools do not imply a clean result.
