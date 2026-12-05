# Local security lab

Everything under this directory is an intentionally vulnerable **fixture**, not production code, not a live scan result, and not a real credential. Do not deploy these fixtures.

- `fixtures/vulnerable-project/` contains an intentionally vulnerable dependency, insecure code, an inert fake token, and an outdated Docker base image.
- `fixtures/patched-project/` contains a patched dependency version for comparison.
- `fixtures/unreachable-project/` contains a vulnerable dependency that the fixture entry point does not import. Lack of an import is not represented as confirmed-unreachable by SentinelOps unless a scanner provides reachability evidence.
- `rules/semgrep.yml` contains local deterministic rules used by the Semgrep adapter. It does not fetch remote rules or require a login.
- `compose.yaml` starts OWASP Juice Shop bound to loopback only. ZAP additionally requires the asset to be explicitly authorized and marked as a lab target. The worker refuses other DAST URLs.

To register a filesystem fixture, create a repository asset with an absolute path under `security-lab/fixtures`, then authorize it. The API and worker both canonicalize the path and reject traversal and symlink escapes.

The scanner adapter requires locally installed binaries; missing scanners remain unavailable and report their install instructions. Parser and normalizer tests use labeled fixture payloads only.
