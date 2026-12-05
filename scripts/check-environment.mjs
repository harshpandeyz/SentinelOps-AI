import { spawnSync } from "node:child_process";

const checks = [];
function commandVersion(command, args) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 5000 });
  if (result.error || result.status !== 0) return null;
  return (result.stdout || result.stderr).trim().split("\n")[0] || "available";
}
function report(name, value, required = false) {
  const state = value ? "OK" : required ? "MISSING" : "not installed (optional)";
  checks.push({ name, value, required });
  console.log(`${state.padEnd(22)} ${name}${value ? ` — ${value}` : ""}`);
}

const nodeParts = process.versions.node.split(".").map(Number);
const supportedNode = nodeParts[0] === 24 && nodeParts[1] >= 11 || nodeParts[0] === 25 || nodeParts[0] === 26;
report("Node.js (>=24.11 <27)", supportedNode ? `v${process.versions.node}` : null, true);
report("pnpm", commandVersion("pnpm", ["--version"]), true);
report("Docker Engine", commandVersion("docker", ["--version"]));
report("Docker Compose", commandVersion("docker", ["compose", "version"]));
report("PostgreSQL CLI psql", commandVersion("psql", ["--version"]));
report("Redis server binary", commandVersion("redis-server", ["--version"]));
report("Python", commandVersion("python3", ["--version"]));
report("Semgrep", commandVersion("semgrep", ["--version"]));
report("Trivy", commandVersion("trivy", ["--version"]));
report("OSV-Scanner", commandVersion("osv-scanner", ["--version"]));
report("OWASP ZAP", commandVersion("zap.sh", ["-version"]));
report("Gitleaks", commandVersion("gitleaks", ["version"]));
report("DATABASE_URL", process.env.DATABASE_URL?.startsWith("postgres") ? "configured" : null, true);
report("REDIS_URL", process.env.REDIS_URL?.startsWith("redis") ? "configured" : null, true);
report("INTEGRATION_ENCRYPTION_KEY", /^[a-f\d]{64}$/i.test(process.env.INTEGRATION_ENCRYPTION_KEY ?? "") ? "32-byte key configured" : null);

if (!commandVersion("docker", ["compose", "version"])) console.log("Fallback: install PostgreSQL and Redis locally, then set DATABASE_URL and REDIS_URL; otherwise install Docker Compose and use `pnpm infra:up`.");
const missing = checks.filter((check) => check.required && !check.value);
if (missing.length) process.exitCode = 1;
