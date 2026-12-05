# Troubleshooting

## `/ready` returns 503

Inspect the returned database and Redis checks. Start the local services with `pnpm infra:up`, then retry `/ready`. A worker status of `stopped` means Redis responds but no fresh worker heartbeat is present; start `pnpm dev` and check worker logs.

## Database migration or seed fails

Check that `DATABASE_URL` names a reachable PostgreSQL database and that PostgreSQL is healthy. Run `pnpm db:generate`, then `pnpm db:migrate`, then `pnpm db:seed`. The seed only creates synthetic demonstration records.

## Scanner appears unavailable

Install the CLI listed on Security Scanning and ensure its executable is on the worker process `PATH`. Restart the worker after changing PATH. An unavailable scanner does not run and does not create findings.

## Scan target is rejected

The asset must be registered and explicitly authorized. Repository targets must resolve to directories below configured `SCAN_ALLOWED_ROOTS` and contain no symlinks. ZAP requires the exact configured local lab URL and explicit lab approval.

## Intelligence source is pending or empty

GitHub Security Advisories requires a token. OSV queries need scanner-produced package inventory. EPSS/KEV remain “not yet ingested” until a successful real sync provides data.

## LLM status says configuration required

Set `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_API_KEY`, and `LLM_MODEL` in `.env` and restart the relevant service. Deterministic scanner, source, risk, and approval flows do not require an LLM.

## Playwright cannot connect

Ensure PostgreSQL/Redis are running. `pnpm e2e` loads `.env` and starts `pnpm dev` if the web server is not already reachable. The integration lifecycle test additionally needs Semgrep on the worker PATH.
