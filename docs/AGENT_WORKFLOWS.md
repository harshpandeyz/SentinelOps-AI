# Agent workflows

The worker runs a persisted LangGraph investigation with PostgreSQL checkpoints. The state path is `RECEIVED → INTELLIGENCE_ENRICHMENT → ASSET_IDENTIFICATION → SECURITY_SCANNING → FINDING_CORRELATION → EXPOSURE_ANALYSIS → RISK_ASSESSMENT → REMEDIATION_PROPOSAL → AWAITING_APPROVAL → VERIFICATION → RESOLVED`; failures can end in `FAILED` or `REQUIRES_REVIEW`.

Agent tools have named allowlists, strict Zod arguments, bounded execution, and structured persisted `AgentEvent` records for calls, results, errors, and transitions. Scanner/advisory text remains untrusted data and cannot authorize a new tool.

An investigation can create an internal recommendation and approval request. The requester cannot approve their own request. A human admin decision is audited and resumes the graph. Verification runs the configured scanner again; a remaining finding leaves the ticket open, while a clean completed scan closes it. No repository edits, PRs, merges, or deployments are performed by an agent. LLM connectivity is optional; with no provider configured, the natural-language feature reports that configuration is required.
