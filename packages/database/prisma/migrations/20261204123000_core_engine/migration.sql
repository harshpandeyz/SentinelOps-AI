-- CreateEnum
CREATE TYPE "ReachabilityStatus" AS ENUM ('CONFIRMED_VULNERABLE', 'POTENTIAL', 'UNREACHABLE', 'UNKNOWN', 'CONFIRMED_REMEDIATED');

-- CreateEnum
CREATE TYPE "RiskCategory" AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "AgentRunStatus" ADD VALUE 'AWAITING_APPROVAL';
ALTER TYPE "AgentRunStatus" ADD VALUE 'REQUIRES_REVIEW';

-- AlterEnum
ALTER TYPE "InvestigationStatus" ADD VALUE 'REQUIRES_REVIEW';

-- AlterEnum
ALTER TYPE "SyncStatus" ADD VALUE 'PENDING_CREDENTIALS';

-- DropForeignKey
ALTER TABLE "Finding" DROP CONSTRAINT "Finding_vulnerabilityId_fkey";

-- AlterTable
ALTER TABLE "Approval" ADD COLUMN     "actionType" TEXT NOT NULL DEFAULT 'REMEDIATION',
ADD COLUMN     "expiresAt" TIMESTAMP(3),
ADD COLUMN     "rejectionReason" TEXT;

-- AlterTable
ALTER TABLE "Asset" ADD COLUMN     "labApproved" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "targetPath" TEXT,
ADD COLUMN     "targetUrl" TEXT;

-- AlterTable
ALTER TABLE "Finding" ADD COLUMN     "description" TEXT,
ADD COLUMN     "endLine" INTEGER,
ADD COLUMN     "evidence" JSONB,
ADD COLUMN     "filePath" TEXT,
ADD COLUMN     "fingerprint" TEXT,
ADD COLUMN     "fixedVersion" TEXT,
ADD COLUMN     "installedVersion" TEXT,
ADD COLUMN     "packageName" TEXT,
ADD COLUMN     "reachability" "ReachabilityStatus" NOT NULL DEFAULT 'UNKNOWN',
ADD COLUMN     "ruleId" TEXT,
ADD COLUMN     "scanId" TEXT,
ADD COLUMN     "scanner" TEXT,
ADD COLUMN     "severity" "Severity",
ADD COLUMN     "startLine" INTEGER,
ADD COLUMN     "title" TEXT,
ALTER COLUMN "vulnerabilityId" DROP NOT NULL;

-- AlterTable
ALTER TABLE "IntelligenceSync" ADD COLUMN     "durationMs" INTEGER,
ADD COLUMN     "errorDetails" JSONB,
ADD COLUMN     "metadata" JSONB,
ADD COLUMN     "recordsFetched" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "recordsSkipped" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "recordsUpdated" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sourceUrl" TEXT;

-- AlterTable
ALTER TABLE "Investigation" ADD COLUMN     "assetId" TEXT,
ADD COLUMN     "checkpointThreadId" TEXT,
ADD COLUMN     "errorMessage" TEXT,
ADD COLUMN     "lastCheckpointAt" TIMESTAMP(3),
ADD COLUMN     "state" JSONB,
ADD COLUMN     "triggerCve" TEXT,
ADD COLUMN     "workflowState" TEXT NOT NULL DEFAULT 'RECEIVED';

-- AlterTable
ALTER TABLE "RemediationTicket" ADD COLUMN     "owner" TEXT,
ADD COLUMN     "patchProposal" TEXT,
ADD COLUMN     "proposedUpgrade" JSONB,
ADD COLUMN     "recommendation" TEXT NOT NULL DEFAULT '',
ADD COLUMN     "verificationStatus" TEXT NOT NULL DEFAULT 'PENDING';

-- AlterTable
ALTER TABLE "Scan" ADD COLUMN     "durationMs" INTEGER,
ADD COLUMN     "logs" JSONB,
ADD COLUMN     "progressPercent" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "report" JSONB,
ADD COLUMN     "scannerVersion" TEXT;

-- AlterTable
ALTER TABLE "Vulnerability" ADD COLUMN     "affectedRanges" JSONB,
ADD COLUMN     "cvssVector" TEXT,
ADD COLUMN     "epssHistory" JSONB,
ADD COLUMN     "epssPercentile" DOUBLE PRECISION,
ADD COLUMN     "fetchedAt" TIMESTAMP(3),
ADD COLUMN     "ingestedAt" TIMESTAMP(3),
ADD COLUMN     "kevDateAdded" TIMESTAMP(3),
ADD COLUMN     "kevDueDate" TIMESTAMP(3),
ADD COLUMN     "kevNotes" TEXT,
ADD COLUMN     "kevRequiredAction" TEXT,
ADD COLUMN     "modifiedAt" TIMESTAMP(3),
ADD COLUMN     "publishedAt" TIMESTAMP(3),
ADD COLUMN     "references" JSONB,
ADD COLUMN     "sourceUrl" TEXT;

-- CreateTable
CREATE TABLE "IntelligenceRecord" (
    "id" TEXT NOT NULL,
    "workspaceId" TEXT NOT NULL,
    "vulnerabilityId" TEXT,
    "provider" TEXT NOT NULL,
    "externalId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "summary" TEXT NOT NULL DEFAULT '',
    "sourceUrl" TEXT NOT NULL,
    "publishedAt" TIMESTAMP(3),
    "modifiedAt" TIMESTAMP(3),
    "fetchedAt" TIMESTAMP(3) NOT NULL,
    "ingestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "payload" JSONB NOT NULL,
    "source" TEXT NOT NULL,
    "environmentLabel" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "IntelligenceRecord_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IntelligenceCursor" (
    "id" TEXT NOT NULL,
    "workspaceId" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "cursor" TEXT,
    "lastSuccessAt" TIMESTAMP(3),
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "IntelligenceCursor_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AssetPackage" (
    "id" TEXT NOT NULL,
    "workspaceId" TEXT NOT NULL,
    "assetId" TEXT NOT NULL,
    "ecosystem" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "packageManager" TEXT,
    "path" TEXT NOT NULL,
    "direct" BOOLEAN NOT NULL DEFAULT false,
    "source" TEXT NOT NULL,
    "environmentLabel" TEXT NOT NULL,
    "discoveredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AssetPackage_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RiskAssessment" (
    "id" TEXT NOT NULL,
    "workspaceId" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,
    "score" DOUBLE PRECISION NOT NULL,
    "category" "RiskCategory" NOT NULL,
    "inputs" JSONB NOT NULL,
    "explanation" TEXT NOT NULL,
    "formula" TEXT NOT NULL,
    "sourceProvenance" JSONB NOT NULL,
    "assessedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "source" TEXT NOT NULL,
    "environmentLabel" TEXT NOT NULL,

    CONSTRAINT "RiskAssessment_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "IntelligenceRecord_workspaceId_provider_ingestedAt_idx" ON "IntelligenceRecord"("workspaceId", "provider", "ingestedAt");

-- CreateIndex
CREATE INDEX "IntelligenceRecord_workspaceId_vulnerabilityId_idx" ON "IntelligenceRecord"("workspaceId", "vulnerabilityId");

-- CreateIndex
CREATE UNIQUE INDEX "IntelligenceRecord_workspaceId_provider_externalId_key" ON "IntelligenceRecord"("workspaceId", "provider", "externalId");

-- CreateIndex
CREATE UNIQUE INDEX "IntelligenceCursor_workspaceId_provider_key" ON "IntelligenceCursor"("workspaceId", "provider");

-- CreateIndex
CREATE INDEX "AssetPackage_workspaceId_ecosystem_name_version_idx" ON "AssetPackage"("workspaceId", "ecosystem", "name", "version");

-- CreateIndex
CREATE UNIQUE INDEX "AssetPackage_assetId_ecosystem_name_version_path_key" ON "AssetPackage"("assetId", "ecosystem", "name", "version", "path");

-- CreateIndex
CREATE INDEX "RiskAssessment_workspaceId_category_assessedAt_idx" ON "RiskAssessment"("workspaceId", "category", "assessedAt");

-- CreateIndex
CREATE INDEX "RiskAssessment_findingId_assessedAt_idx" ON "RiskAssessment"("findingId", "assessedAt");

-- CreateIndex
CREATE UNIQUE INDEX "Finding_assetId_fingerprint_key" ON "Finding"("assetId", "fingerprint");

-- CreateIndex
CREATE UNIQUE INDEX "Investigation_checkpointThreadId_key" ON "Investigation"("checkpointThreadId");

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_vulnerabilityId_fkey" FOREIGN KEY ("vulnerabilityId") REFERENCES "Vulnerability"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Investigation" ADD CONSTRAINT "Investigation_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IntelligenceRecord" ADD CONSTRAINT "IntelligenceRecord_workspaceId_fkey" FOREIGN KEY ("workspaceId") REFERENCES "Workspace"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IntelligenceRecord" ADD CONSTRAINT "IntelligenceRecord_vulnerabilityId_fkey" FOREIGN KEY ("vulnerabilityId") REFERENCES "Vulnerability"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IntelligenceCursor" ADD CONSTRAINT "IntelligenceCursor_workspaceId_fkey" FOREIGN KEY ("workspaceId") REFERENCES "Workspace"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AssetPackage" ADD CONSTRAINT "AssetPackage_workspaceId_fkey" FOREIGN KEY ("workspaceId") REFERENCES "Workspace"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AssetPackage" ADD CONSTRAINT "AssetPackage_assetId_fkey" FOREIGN KEY ("assetId") REFERENCES "Asset"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskAssessment" ADD CONSTRAINT "RiskAssessment_workspaceId_fkey" FOREIGN KEY ("workspaceId") REFERENCES "Workspace"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskAssessment" ADD CONSTRAINT "RiskAssessment_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding"("id") ON DELETE CASCADE ON UPDATE CASCADE;
