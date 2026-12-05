import { Queue } from "bullmq";
import { env } from "@sentinel/config";

export const queueNames = {
  intelligence: "sentinel-intelligence-sync",
  scans: "sentinel-security-scans",
  investigations: "sentinel-investigations",
  verification: "sentinel-remediation-verification",
  evaluations: "sentinel-evaluations",
} as const;

function redisConnection() {
  const url = new URL(env.REDIS_URL);
  return {
    host: url.hostname,
    port: Number(url.port || 6379),
    ...(url.username ? { username: decodeURIComponent(url.username) } : {}),
    ...(url.password ? { password: decodeURIComponent(url.password) } : {}),
    ...(url.pathname.length > 1 ? { db: Number(url.pathname.slice(1)) } : {}),
    ...(url.protocol === "rediss:" ? { tls: {} } : {}),
    maxRetriesPerRequest: null as null,
  };
}

export function createJobQueues() {
  const connection = redisConnection();
  const defaults = { attempts: 3, backoff: { type: "exponential" as const, delay: 2000 }, removeOnComplete: { count: 500 }, removeOnFail: { count: 1000 } };
  return {
    intelligence: new Queue(queueNames.intelligence, { connection, defaultJobOptions: defaults }),
    scans: new Queue(queueNames.scans, { connection, defaultJobOptions: defaults }),
    investigations: new Queue(queueNames.investigations, { connection, defaultJobOptions: defaults }),
    verification: new Queue(queueNames.verification, { connection, defaultJobOptions: defaults }),
    evaluations: new Queue(queueNames.evaluations, { connection, defaultJobOptions: defaults }),
    async close() { await Promise.all([this.intelligence.close(), this.scans.close(), this.investigations.close(), this.verification.close(), this.evaluations.close()]); },
  };
}

export type JobQueues = ReturnType<typeof createJobQueues>;
