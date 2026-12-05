# Threat intelligence

Adapters are implemented for NVD CVE API 2.0, CISA Known Exploited Vulnerabilities, FIRST EPSS, OSV, and GitHub Security Advisories. External payloads are Zod-validated before persistence. Records retain provider, source URL, fetched time, ingested time, publication/modification data where available, and the run's status/count/error/duration.

NVD supports pagination and incremental modified-time sync; adapters use bounded retries/backoff and deduplicate by provider/external identifier. A source failure remains on that source's `IntelligenceSync` while other requested sources continue. EPSS probability and percentile strings are retained without category rounding. KEV matching does not treat missing sync data as a false result.

GitHub Security Advisories requires a configured token. Without credentials, the UI reports pending credentials. OSV query behavior depends on actual package inventory from scans. Do not interpret zero records as a source success unless the persisted sync says it completed and its source-specific context shows queries were made.
