import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const apiUrl = (process.env.EVALUATION_API_URL ?? "http://127.0.0.1:4000").replace(/\/$/, "");
const email = process.env.DEMO_ADMIN_EMAIL;
const password = process.env.DEMO_ADMIN_PASSWORD;
if (!email || !password) throw new Error("Set DEMO_ADMIN_EMAIL and DEMO_ADMIN_PASSWORD in .env before starting an evaluation run.");

function cookies(response) {
  return (response.headers.getSetCookie?.() ?? []).map((value) => value.split(";")[0]).join("; ");
}
async function json(response) {
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new Error(`${response.status} ${JSON.stringify(body)}`);
  return body;
}

const csrfResponse = await fetch(`${apiUrl}/api/auth/csrf`);
const csrfBody = await json(csrfResponse);
const csrfCookie = cookies(csrfResponse);
const loginResponse = await fetch(`${apiUrl}/api/auth/login`, {
  method: "POST",
  headers: { "content-type": "application/json", cookie: csrfCookie, "x-csrf-token": csrfBody.token, origin: process.env.WEB_ORIGIN ?? "http://localhost:5173" },
  body: JSON.stringify({ email, password }),
});
await json(loginResponse);
const cookie = [csrfCookie, cookies(loginResponse)].filter(Boolean).join("; ");
const startResponse = await fetch(`${apiUrl}/api/evaluations`, {
  method: "POST",
  headers: { "content-type": "application/json", cookie, "x-csrf-token": csrfBody.token, origin: process.env.WEB_ORIGIN ?? "http://localhost:5173" },
  body: "{}",
});
const run = await json(startResponse);
console.log(`Queued evaluation ${run.id}`);

let report;
for (let attempt = 0; attempt < 180; attempt += 1) {
  await new Promise((resolve) => setTimeout(resolve, 2000));
  const response = await fetch(`${apiUrl}/api/evaluations/${run.id}/report`, { headers: { cookie } });
  if (!response.ok) throw new Error(`Could not read evaluation ${run.id}: ${response.status} ${await response.text()}`);
  report = await response.json();
  if (["COMPLETED", "FAILED"].includes(report.status)) break;
}
if (!report || !["COMPLETED", "FAILED"].includes(report.status)) throw new Error(`Evaluation ${run.id} did not finish within 6 minutes.`);

const results = report.results.filter((result) => result.metric.startsWith("scenario:"));
const summary = {
  runId: report.id,
  status: report.status,
  scenarioCount: results.length,
  passed: results.filter((result) => result.details?.outcome === "PASSED").length,
  failed: results.filter((result) => result.details?.outcome === "FAILED").length,
  skipped: results.filter((result) => result.details?.outcome === "SKIPPED").length,
  metrics: report.results.filter((result) => !result.metric.startsWith("scenario:")).map(({ metric, value, details }) => ({ metric, value, details })),
  scenarios: results.map(({ metric, details }) => ({ id: metric.slice("scenario:".length), outcome: details?.outcome, durationMs: details?.durationMs, reason: details?.reason ?? null })),
};
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const reportsDirectory = path.join(root, "evaluation", "reports");
await mkdir(reportsDirectory, { recursive: true });
await writeFile(path.join(reportsDirectory, `${report.id}.json`), `${JSON.stringify(summary, null, 2)}\n`, { mode: 0o600 });
console.log(JSON.stringify(summary, null, 2));
if (report.status === "FAILED") process.exitCode = 1;
