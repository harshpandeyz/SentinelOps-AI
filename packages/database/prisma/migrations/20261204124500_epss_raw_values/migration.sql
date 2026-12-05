-- AlterTable
ALTER TABLE "Vulnerability" ADD COLUMN     "epssAsOf" TIMESTAMP(3),
ADD COLUMN     "epssPercentileRaw" TEXT,
ADD COLUMN     "epssScoreRaw" TEXT;
