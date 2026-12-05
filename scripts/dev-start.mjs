import { spawn } from "node:child_process";

function run(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: "inherit", env: process.env });
    child.once("error", reject);
    child.once("exit", (code, signal) => code === 0 ? resolve() : reject(new Error(`${command} exited with ${signal ?? code}`)));
  });
}

await run("docker", ["compose", "-f", "infrastructure/compose.yaml", "up", "-d"]);
const dev = spawn("pnpm", ["dev"], { stdio: "inherit", env: process.env });
const stop = (signal) => dev.kill(signal);
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
dev.once("exit", (code, signal) => { process.exitCode = code ?? (signal ? 1 : 0); });
