import { spawn } from "node:child_process";

function run(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: "inherit", env: process.env });
    child.once("error", reject);
    child.once("exit", (code, signal) => code === 0 ? resolve() : reject(new Error(`${command} exited with ${signal ?? code}`)));
  });
}

await run("pnpm", ["--filter", "@sentinel/database", "exec", "prisma", "migrate", "deploy"]);
await run("pnpm", ["--filter", "@sentinel/database", "exec", "tsx", "prisma/seed.ts"]);

const api = spawn("pnpm", ["--filter", "@sentinel/api", "exec", "tsx", "src/index.ts"], { stdio: "inherit", env: process.env });
const stop = (signal) => api.kill(signal);
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
api.once("error", (error) => { console.error("Could not start API:", error.message); process.exitCode = 1; });
api.once("exit", (code, signal) => { process.exitCode = code ?? (signal ? 1 : 0); });
