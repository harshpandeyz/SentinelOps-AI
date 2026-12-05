import "./telemetry.js";
import { env } from "@sentinel/config";
import { prisma } from "@sentinel/database";
import { buildServer, createRedis } from "./server.js";
import { createJobQueues } from "./jobs.js";

const redis = createRedis();
await redis.connect().catch(() => undefined);
const jobs = createJobQueues();
const app = await buildServer({ redis, jobs });

try {
  await app.listen({ host: env.API_HOST, port: env.API_PORT });
} catch (error) {
  app.log.error(error);
  await jobs.close();
  await prisma.$disconnect();
  redis.disconnect();
  process.exit(1);
}

const shutdown = async () => {
  await app.close();
  await jobs.close();
  await prisma.$disconnect();
  redis.disconnect();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
