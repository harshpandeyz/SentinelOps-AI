# Scanner integrations

Scanner adapters implement availability/version checks, target validation, argument-array execution, output parsing, and finding normalization. Scan results store scanner version, status, duration, source/environment labels, sanitized report, findings, and bounded logs.

| Scanner | Purpose | Target restrictions |
| --- | --- | --- |
| Semgrep | SAST | Registered authorized local path under `SCAN_ALLOWED_ROOTS` |
| Trivy | Filesystem, dependency, config and supported image modes | Registered authorized local path; exact supported mode depends on installed CLI |
| OSV-Scanner | Dependency advisory scan | Registered authorized local path |
| OWASP ZAP | DAST baseline | Exact configured, explicitly approved local Juice Shop or DVWA URL |
| Gitleaks | Secret detection | Registered authorized local path; results redact secret values |

Missing binaries show unavailable status with install instructions and do not produce results. Fixture parsers and custom Semgrep rules use synthetic, inert test content. Every scan must have an authorized asset. Path traversal, symlink escape, timeout, output-size, and memory guards are enforced in the scanner package.

Install scanner tools using their official installation guidance. The current environment's exact installed/missing list is recorded in [BUILD_STATUS.md](../BUILD_STATUS.md) and in the live Security Scanning screen.
