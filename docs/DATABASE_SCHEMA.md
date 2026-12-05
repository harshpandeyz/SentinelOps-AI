# Database schema

Prisma schema: `packages/database/prisma/schema.prisma`. Migrations are under `packages/database/prisma/migrations/` and are applied with `pnpm db:migrate`.

The schema includes `User`, `Workspace`, `Role`, workspace memberships, `Session`, `Asset`, `Integration`, `Vulnerability`, `Finding`, `Scan`, `ScanFinding`, `Investigation`, `AgentRun`, `AgentEvent`, `RemediationTicket`, `Approval`, `AuditEvent`, `IntelligenceSync`, `IntelligenceRecord`, `AssetPackage`, `RiskAssessment`, `EvaluationRun`, and `EvaluationResult`. Tenant-owned records carry a workspace foreign key and relevant query indexes. Unique constraints protect role keys, membership pairs, integration provider/workspace pairs, provider identifiers, and evaluation result identities where applicable.

The seed is idempotent and labels its sample workspace and data synthetic. It contains no real source ingestions or live scanner findings. See the schema for exact relation cardinalities, enum values, indexes, and nullable fields.
