import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { z } from "zod";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../");
dotenv.config({ path: path.join(rootDir, ".env") });

const configSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  API_HOST: z.string().default("127.0.0.1"),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  WEB_ORIGIN: z.string().url().default("http://localhost:5173"),
  DATABASE_URL: z.string().url(),
  REDIS_URL: z.string().url(),
  SESSION_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(12),
  INTEGRATION_ENCRYPTION_KEY: z.string().default(""),
  DEMO_ADMIN_EMAIL: z.string().email().default("admin@sentinelops.local"),
  DEMO_ADMIN_PASSWORD: z.string().min(14).default("SentinelDemo-ChangeMe-2026!"),
  NVD_API_KEY: z.string().optional().default(""),
  GITHUB_TOKEN: z.string().optional().default(""),
  LLM_PROVIDER: z.string().optional().default(""),
  LLM_BASE_URL: z.string().url().default("https://api.openai.com/v1"),
  LLM_API_KEY: z.string().optional().default(""),
  LLM_MODEL: z.string().optional().default(""),
  SCANNER_TIMEOUT_MS: z.coerce.number().int().min(1000).max(600000).default(180000),
  SCANNER_MAX_OUTPUT_BYTES: z.coerce.number().int().min(1024).max(20_000_000).default(10_000_000),
  SCANNER_MAX_MEMORY_MB: z.coerce.number().int().min(256).max(16_384).default(2048),
  SCAN_ALLOWED_ROOTS: z.string().default(path.join(rootDir, "security-lab", "fixtures")),
  SECURITY_LAB_JUICE_SHOP_URL: z.string().url().default("http://host.docker.internal:3000"),
  APPROVAL_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(24),
  RISK_SCORING_CONFIG: z.string().default('{"cvssWeight":5,"epssWeight":25,"criticality":{"CRITICAL":15,"HIGH":12,"MEDIUM":8,"LOW":4},"exposure":{"INTERNET":10,"INTERNAL":6,"RESTRICTED":2,"UNKNOWN":5},"environment":{"production":5,"staging":3,"development":1,"unknown":5},"reachabilityAdjustment":{"CONFIRMED_VULNERABLE":10,"POTENTIAL":4,"UNREACHABLE":-20,"UNKNOWN":0,"CONFIRMED_REMEDIATED":-100},"thresholds":{"critical":80,"high":60,"medium":30,"unknownReachabilityFloor":45,"kevFloor":80}}'),
});

export const env = configSchema.parse(process.env);
const riskConfigSchema = z.object({
  cvssWeight: z.number().positive().max(10),
  epssWeight: z.number().nonnegative().max(100),
  criticality: z.record(z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]), z.number().min(0).max(100)),
  exposure: z.record(z.enum(["INTERNET", "INTERNAL", "RESTRICTED", "UNKNOWN"]), z.number().min(0).max(100)),
  environment: z.record(z.string().min(1), z.number().min(0).max(100)),
  reachabilityAdjustment: z.record(z.enum(["CONFIRMED_VULNERABLE", "POTENTIAL", "UNREACHABLE", "UNKNOWN", "CONFIRMED_REMEDIATED"]), z.number().min(-100).max(100)),
  thresholds: z.object({ critical: z.number().min(0).max(100), high: z.number().min(0).max(100), medium: z.number().min(0).max(100), unknownReachabilityFloor: z.number().min(0).max(100), kevFloor: z.number().min(0).max(100) }).strict(),
}).strict();
export const riskScoringConfig = riskConfigSchema.parse(JSON.parse(env.RISK_SCORING_CONFIG));
export { rootDir };
