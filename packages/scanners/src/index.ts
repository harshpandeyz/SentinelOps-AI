import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, readdir, realpath, rm, stat } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { env, rootDir } from "@sentinel/config";
import { scannerIds } from "@sentinel/contracts";
import { z } from "zod";

export type ScannerId = (typeof scannerIds)[number];
export type AssetTarget = {
  id: string;
  name: string;
  kind: string;
  authorized: boolean;
  targetPath: string | null;
  targetUrl: string | null;
  labApproved: boolean;
  environmentLabel: string;
};

export type NormalizedScannerFinding = {
  fingerprint: string;
  ruleId: string;
  title: string;
  description: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  filePath: string | null;
  startLine: number | null;
  endLine: number | null;
  reachability: "CONFIRMED_VULNERABLE" | "POTENTIAL" | "UNREACHABLE" | "UNKNOWN";
  packageName: string | null;
  installedVersion: string | null;
  fixedVersion: string | null;
  vulnerabilityId: string | null;
  references: string[];
  evidence: Record<string, unknown>;
};

type ValidatedTarget = { kind: "path"; path: string; relativePath: string } | { kind: "url"; url: string };
type ProcessOutput = { stdout: string; stderr: string; exitCode: number; reportPath: string | null; tempDirectory: string };
type ScannerResult = { version: string; findings: NormalizedScannerFinding[]; packages: Array<{ ecosystem: string; name: string; version: string; packageManager: string | null; path: string; direct: boolean }>; summary: string };

export type ScannerAvailability = { id: ScannerId; name: string; available: boolean; version: string | null; installInstructions: string; unavailableReason: string | null };

export interface ScannerAdapter {
  id: ScannerId;
  name: string;
  installInstructions: string;
  checkAvailability(): Promise<ScannerAvailability>;
  getVersion(): Promise<string | null>;
  validateTarget(asset: AssetTarget): Promise<ValidatedTarget>;
  executeScan(target: ValidatedTarget, options: Record<string, unknown>): Promise<ProcessOutput>;
  parseResults(output: ProcessOutput): Promise<unknown[]>;
  normalizeFindings(results: unknown[], target: ValidatedTarget, asset: AssetTarget): NormalizedScannerFinding[];
}

export class ScannerUnavailableError extends Error {
  constructor(public scannerId: ScannerId, public instructions: string) { super(`${scannerId} is unavailable. ${instructions}`); }
}

export class UnsafeScanTargetError extends Error {}
export class ScannerExecutionError extends Error {}

const scannerDefinition = {
  SEMGREP: { name: "Semgrep SAST", command: "semgrep", versionArgs: ["--version"], install: "Install with `brew install semgrep` or `uv tool install semgrep`, then check availability again." },
  TRIVY_FS: { name: "Trivy filesystem/dependency/config scan", command: "trivy", versionArgs: ["--version"], install: "Install Trivy from https://trivy.dev/latest/getting-started/installation/ (for macOS: `brew install trivy`)." },
  OSV_SCANNER: { name: "OSV-Scanner SCA", command: "osv-scanner", versionArgs: ["--version"], install: "Install OSV-Scanner from https://google.github.io/osv-scanner/installation/ (Homebrew: `brew install osv-scanner`)." },
  OWASP_ZAP: { name: "OWASP ZAP DAST baseline", command: "zap-baseline.py", versionArgs: ["-version"], install: "Start the local OWASP Juice Shop lab with `docker compose -f security-lab/compose.yaml up -d`, then pull the ZAP image with `docker pull ghcr.io/zaproxy/zaproxy:stable` or install ZAP from https://www.zaproxy.org/download/." },
  GITLEAKS: { name: "Gitleaks secrets", command: "gitleaks", versionArgs: ["version"], install: "Install Gitleaks from https://github.com/gitleaks/gitleaks#installing (for macOS: `brew install gitleaks`)." },
} as const;

const severityValues = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
const scannerOptionSchema = z.object({}).strict();

function severity(value: unknown, fallback: NormalizedScannerFinding["severity"] = "INFO"): NormalizedScannerFinding["severity"] {
  if (typeof value !== "string") return fallback;
  const normalized = value.toUpperCase();
  if ((severityValues as readonly string[]).includes(normalized)) return normalized as NormalizedScannerFinding["severity"];
  if (normalized === "ERROR" || normalized === "FAIL") return "HIGH";
  if (normalized === "WARNING" || normalized === "WARN") return "MEDIUM";
  if (normalized === "INFORMATIONAL") return "INFO";
  return fallback;
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function array(value: unknown): unknown[] { return Array.isArray(value) ? value : []; }
function string(value: unknown, max = 8000): string { return typeof value === "string" ? value.slice(0, max) : ""; }
function nullableString(value: unknown, max = 1024): string | null { const result = string(value, max).trim(); return result || null; }
function safeLine(value: unknown): number | null { return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? Math.min(value, 2_000_000) : null; }
function stableHash(value: string): string { return createHash("sha256").update(value).digest("hex"); }

function allowedRoots(): string[] { return env.SCAN_ALLOWED_ROOTS.split(path.delimiter).map((item) => item.trim()).filter(Boolean).map((item) => path.resolve(rootDir, item)); }

function isWithin(root: string, target: string): boolean {
  const relative = path.relative(root, target);
  return relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative));
}

async function rejectNestedSymlinks(targetRoot: string): Promise<void> {
  const pending: Array<{ directory: string; depth: number }> = [{ directory: targetRoot, depth: 0 }];
  let visited = 0;
  while (pending.length) {
    const current = pending.pop()!;
    if (current.depth > 64) throw new UnsafeScanTargetError("Scan target directory depth exceeds the safe limit");
    const entries = await readdir(current.directory, { withFileTypes: true });
    for (const entry of entries) {
      visited += 1;
      if (visited > 100_000) throw new UnsafeScanTargetError("Scan target contains too many entries for safe target validation");
      const entryPath = path.join(current.directory, entry.name);
      if (entry.isSymbolicLink()) throw new UnsafeScanTargetError(`Scan target contains a symbolic link: ${path.relative(targetRoot, entryPath)}`);
      if (entry.isDirectory()) pending.push({ directory: entryPath, depth: current.depth + 1 });
    }
  }
}

export async function validateAssetPath(targetPath: string | null): Promise<ValidatedTarget> {
  if (!targetPath || targetPath.length > 1024 || targetPath.includes("\0")) throw new UnsafeScanTargetError("Register a local scan path on the asset before scanning");
  const resolved = path.resolve(targetPath);
  for (const root of allowedRoots()) {
    try {
      const [safeRoot, safeTarget] = await Promise.all([realpath(root), realpath(resolved)]);
      if (!isWithin(safeRoot, safeTarget)) continue;
      const targetStat = await stat(safeTarget);
      if (!targetStat.isDirectory()) throw new UnsafeScanTargetError("The registered scan target must be a directory");
      await rejectNestedSymlinks(safeTarget);
      return { kind: "path", path: safeTarget, relativePath: path.relative(safeRoot, safeTarget) || "." };
    } catch (error) {
      if (error instanceof UnsafeScanTargetError) throw error;
    }
  }
  throw new UnsafeScanTargetError("Scan target is missing, outside configured scan roots, or resolves through a symlink outside the allowed root");
}

export async function validateLabUrl(asset: AssetTarget): Promise<ValidatedTarget> {
  if (asset.kind !== "APPLICATION" || !asset.labApproved || !asset.targetUrl) throw new UnsafeScanTargetError("ZAP is restricted to an explicitly approved local OWASP Juice Shop or DVWA lab asset");
  let target: URL;
  let approved: URL;
  try { target = new URL(asset.targetUrl); approved = new URL(env.SECURITY_LAB_JUICE_SHOP_URL); } catch { throw new UnsafeScanTargetError("The registered DAST target is not a valid URL"); }
  const localLabHost = ["host.docker.internal", "localhost", "127.0.0.1"].includes(approved.hostname);
  const localLabPort = ["3000", "8081"].includes(approved.port);
  if (!localLabHost || !localLabPort || approved.pathname !== "/" || target.href !== approved.href || target.username || target.password || !["http:", "https:"].includes(target.protocol)) throw new UnsafeScanTargetError(`ZAP target must exactly match the approved local lab URL ${approved.href}`);
  return { kind: "url", url: target.href };
}

function runnerEnvironment(tempDirectory: string): NodeJS.ProcessEnv {
  return { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: tempDirectory, TMPDIR: tempDirectory, TEMP: tempDirectory, NO_COLOR: "1", CI: "true", SEMGREP_SEND_METRICS: "off", LANG: "C.UTF-8" };
}

export async function runScannerCommand(command: string, args: string[], cwd: string, tempDirectory: string, timeoutMs = env.SCANNER_TIMEOUT_MS): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env: runnerEnvironment(tempDirectory), shell: false, detached: process.platform !== "win32", windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const killTree = (signal: NodeJS.Signals) => {
      if (process.platform !== "win32" && child.pid) {
        try { process.kill(-child.pid, signal); return; } catch { /* the process may already have exited */ }
      }
      child.kill(signal);
    };
    let stdout = "";
    let stderr = "";
    let size = 0;
    let timedOut = false;
    let oversized = false;
    let memoryExceeded = false;
    let monitoring = false;
    const append = (buffer: Buffer, current: string) => {
      size += buffer.byteLength;
      if (size > env.SCANNER_MAX_OUTPUT_BYTES) {
        oversized = true;
        killTree("SIGKILL");
        return current;
      }
      return current + buffer.toString("utf8");
    };
    child.stdout.on("data", (chunk: Buffer) => { stdout = append(chunk, stdout); });
    child.stderr.on("data", (chunk: Buffer) => { stderr = append(chunk, stderr); });
    const memoryMonitor = setInterval(() => {
      if (!child.pid || monitoring || memoryExceeded) return;
      monitoring = true;
      const ps = spawn("ps", ["-o", "rss=", ...(process.platform !== "win32" ? ["-g", String(child.pid)] : ["-p", String(child.pid)])], { shell: false, windowsHide: true, stdio: ["ignore", "pipe", "ignore"] });
      let rss = "";
      ps.stdout.on("data", (chunk: Buffer) => { rss += chunk.toString("utf8"); });
      ps.on("close", () => {
        monitoring = false;
        const memoryKb = rss.split(/\s+/).map(Number).filter(Number.isFinite).reduce((sum, value) => sum + value, 0);
        if (memoryKb > env.SCANNER_MAX_MEMORY_MB * 1024) {
          memoryExceeded = true;
          killTree("SIGKILL");
        }
      });
      ps.on("error", () => { monitoring = false; });
    }, 1000);
    memoryMonitor.unref();
    const timer = setTimeout(() => { timedOut = true; killTree("SIGTERM"); setTimeout(() => killTree("SIGKILL"), 1500).unref(); }, timeoutMs);
    child.on("error", (error) => { clearTimeout(timer); clearInterval(memoryMonitor); reject(error); });
    child.on("close", (code) => {
      clearTimeout(timer);
      clearInterval(memoryMonitor);
      if (oversized) return reject(new ScannerExecutionError(`Scanner output exceeded the ${env.SCANNER_MAX_OUTPUT_BYTES} byte limit`));
      if (memoryExceeded) return reject(new ScannerExecutionError(`Scanner exceeded the ${env.SCANNER_MAX_MEMORY_MB} MB process memory limit`));
      if (timedOut) return reject(new ScannerExecutionError(`Scanner exceeded the ${timeoutMs} ms execution timeout`));
      resolve({ stdout, stderr, exitCode: code ?? 1 });
    });
  });
}

async function versionFrom(command: string, args: string[]): Promise<string | null> {
  let temp = "";
  try {
    temp = await mkdtemp(path.join(os.tmpdir(), "sentinelops-version-"));
    const result = await runScannerCommand(command, args, temp, temp, 5000);
    const value = `${result.stdout}\n${result.stderr}`.trim().split("\n")[0]?.trim().slice(0, 160);
    return result.exitCode === 0 && value ? value : null;
  } catch { return null; }
  finally { if (temp) await rm(temp, { recursive: true, force: true }); }
}

async function hasDockerImage(image: string): Promise<string | null> {
  let temp = "";
  try {
    temp = await mkdtemp(path.join(os.tmpdir(), "sentinelops-docker-check-"));
    const result = await runScannerCommand("docker", ["image", "inspect", "--format", "{{index .RepoDigests 0}}", image], temp, temp, 5000);
    return result.exitCode === 0 ? (result.stdout.trim() || image) : null;
  } catch { return null; }
  finally { if (temp) await rm(temp, { recursive: true, force: true }); }
}

const semgrepResultSchema = z.object({ results: z.array(z.unknown()).default([]) }).passthrough();
const trivyResultSchema = z.object({ Results: z.array(z.unknown()).optional().default([]), Packages: z.array(z.unknown()).optional() }).passthrough();
const osvResultSchema = z.object({ results: z.array(z.unknown()).optional().default([]) }).passthrough();
const gitleaksResultsSchema = z.array(z.unknown());
const zapResultSchema = z.object({ site: z.array(z.unknown()).optional().default([]) }).passthrough();

function scannerFilePath(value: unknown, target: ValidatedTarget): string | null {
  if (target.kind !== "path" || typeof value !== "string") return null;
  const absolute = path.isAbsolute(value) ? path.resolve(value) : path.resolve(target.path, value);
  return isWithin(target.path, absolute) ? path.relative(target.path, absolute) || "." : null;
}

function baseFinding(scanner: ScannerId, asset: AssetTarget, ruleId: string, filePath: string | null, line: number | null, packageName: string | null, installedVersion: string | null): NormalizedScannerFinding {
  const key = [scanner, asset.id, ruleId, filePath ?? "", String(line ?? ""), packageName ?? "", installedVersion ?? ""].join("|");
  return { fingerprint: stableHash(key), ruleId: ruleId.slice(0, 512), title: ruleId.slice(0, 1000), description: "", severity: "INFO", filePath, startLine: line, endLine: null, reachability: "UNKNOWN", packageName, installedVersion, fixedVersion: null, vulnerabilityId: null, references: [], evidence: {} };
}

function normalizeSemgrep(raw: unknown, target: ValidatedTarget, asset: AssetTarget): NormalizedScannerFinding[] {
  const parsed = semgrepResultSchema.parse(raw);
  return parsed.results.map((result) => {
    const item = record(result);
    const extra = record(item.extra);
    const metadata = record(extra.metadata);
    const reportedRuleId = string(item.check_id, 512) || "semgrep-rule";
    // Semgrep prefixes custom rule IDs with the config file path. Strip that host-specific prefix so
    // persisted finding identifiers stay stable across local and container runs.
    const ruleId = reportedRuleId.replace(/^.*\.rules\./, "");
    const filePath = scannerFilePath(item.path, target);
    const start = record(item.start);
    const end = record(item.end);
    const finding = baseFinding("SEMGREP", asset, ruleId, filePath, safeLine(start.line), null, null);
    finding.title = string(extra.message, 1000) || ruleId;
    finding.description = string(extra.message, 8000);
    finding.severity = severity(extra.severity, "MEDIUM");
    finding.endLine = safeLine(end.line);
    finding.evidence = { source: "semgrep-json", ...(metadata.cwe ? { cwe: metadata.cwe } : {}), ...(metadata.confidence ? { confidence: metadata.confidence } : {}) };
    finding.reachability = "POTENTIAL";
    return finding;
  });
}

function normalizeTrivy(raw: unknown, target: ValidatedTarget, asset: AssetTarget): { findings: NormalizedScannerFinding[]; packages: ScannerResult["packages"] } {
  const parsed = trivyResultSchema.parse(raw);
  const findings: NormalizedScannerFinding[] = [];
  const packages: ScannerResult["packages"] = [];
  for (const result of parsed.Results) {
    const resultRecord = record(result);
    const targetPath = scannerFilePath(resultRecord.Target, target);
    for (const vuln of array(resultRecord.Vulnerabilities)) {
      const item = record(vuln);
      const rule = string(item.VulnerabilityID, 256) || "trivy-vulnerability";
      const packageName = nullableString(item.PkgName, 512);
      const installedVersion = nullableString(item.InstalledVersion, 256);
      const finding = baseFinding("TRIVY_FS", asset, rule, targetPath, null, packageName, installedVersion);
      finding.title = string(item.Title, 1000) || rule;
      finding.description = string(item.Description, 8000);
      finding.severity = severity(item.Severity);
      finding.fixedVersion = nullableString(item.FixedVersion, 256);
      finding.vulnerabilityId = /^CVE-\d{4}-\d{4,}$/i.test(rule) ? rule.toUpperCase() : null;
      finding.references = array(item.References).filter((value): value is string => typeof value === "string" && /^https?:\/\//i.test(value)).slice(0, 20);
      finding.evidence = { source: "trivy-json", ...(item.PkgPath ? { packagePath: string(item.PkgPath, 1024) } : {}) };
      finding.reachability = "CONFIRMED_VULNERABLE";
      findings.push(finding);
    }
    for (const misconfiguration of array(resultRecord.Misconfigurations)) {
      const item = record(misconfiguration);
      const rule = string(item.ID, 256) || "trivy-misconfiguration";
      const finding = baseFinding("TRIVY_FS", asset, rule, targetPath, safeLine(item.StartLine), null, null);
      finding.title = string(item.Title, 1000) || rule;
      finding.description = string(item.Description, 8000);
      finding.severity = severity(item.Severity);
      finding.evidence = { source: "trivy-json", ...(item.Resolution ? { resolution: string(item.Resolution, 4000) } : {}) };
      finding.reachability = "POTENTIAL";
      findings.push(finding);
    }
    for (const secret of array(resultRecord.Secrets)) {
      const item = record(secret);
      const rule = string(item.RuleID, 256) || "trivy-secret";
      const finding = baseFinding("TRIVY_FS", asset, rule, targetPath, safeLine(item.StartLine), nullableString(item.Title, 512), null);
      finding.title = string(item.Title, 1000) || rule;
      finding.description = "Potential secret detected. Secret contents are redacted and were not stored.";
      finding.severity = severity(item.Severity, "HIGH");
      finding.evidence = { source: "trivy-json", redacted: true };
      finding.reachability = "POTENTIAL";
      findings.push(finding);
    }
    for (const pkg of array(resultRecord.Packages)) {
      const item = record(pkg);
      const packageName = nullableString(item.Name, 512);
      const version = nullableString(item.Version, 256);
      if (!packageName || !version) continue;
      packages.push({ ecosystem: string(resultRecord.Type, 128) || "unknown", name: packageName, version, packageManager: nullableString(resultRecord.Type, 128), path: targetPath ?? ".", direct: false });
    }
  }
  return { findings, packages };
}

function normalizeOsv(raw: unknown, target: ValidatedTarget, asset: AssetTarget): { findings: NormalizedScannerFinding[]; packages: ScannerResult["packages"] } {
  const parsed = osvResultSchema.parse(raw);
  const findings: NormalizedScannerFinding[] = [];
  const packages: ScannerResult["packages"] = [];
  for (const result of parsed.results) {
    const resultRecord = record(result);
    const sourcePath = scannerFilePath(record(resultRecord.source).path, target);
    for (const packageResult of array(resultRecord.packages)) {
      const packageRecord = record(packageResult);
      const pkg = record(packageRecord.package);
      const name = nullableString(pkg.name, 512);
      const version = nullableString(pkg.version, 256);
      const ecosystem = string(pkg.ecosystem, 128) || "unknown";
      if (name && version) packages.push({ ecosystem, name, version, packageManager: ecosystem, path: sourcePath ?? ".", direct: false });
      for (const vulnerability of array(packageRecord.vulnerabilities)) {
        const item = record(vulnerability);
        const rule = string(item.id, 256) || "osv-advisory";
        const aliases = array(item.aliases).filter((value): value is string => typeof value === "string");
        const cve = aliases.find((alias) => /^CVE-\d{4}-\d{4,}$/i.test(alias));
        const references = array(item.references).map((reference) => record(reference).url).filter((value): value is string => typeof value === "string" && /^https?:\/\//i.test(value)).slice(0, 20);
        const finding = baseFinding("OSV_SCANNER", asset, rule, sourcePath, null, name, version);
        finding.title = string(item.summary, 1000) || rule;
        finding.description = string(item.details, 8000);
        finding.severity = severity(array(item.severity).map((value) => record(value).score).find((value) => typeof value === "string"), "MEDIUM");
        finding.fixedVersion = null;
        finding.vulnerabilityId = cve?.toUpperCase() ?? null;
        finding.references = references;
        finding.evidence = { source: "osv-scanner-json", ecosystem, packageName: name, version };
        finding.reachability = "CONFIRMED_VULNERABLE";
        findings.push(finding);
      }
    }
  }
  return { findings, packages };
}

function normalizeGitleaks(raw: unknown, target: ValidatedTarget, asset: AssetTarget): NormalizedScannerFinding[] {
  return gitleaksResultsSchema.parse(raw).map((result) => {
    const item = record(result);
    const rule = string(item.RuleID, 256) || "gitleaks-secret";
    const filePath = scannerFilePath(item.File, target);
    const finding = baseFinding("GITLEAKS", asset, rule, filePath, safeLine(item.StartLine), null, null);
    finding.fingerprint = string(item.Fingerprint, 256) || finding.fingerprint;
    finding.title = `Potential secret: ${rule}`;
    finding.description = "Potential secret detected. Secret values and match text are redacted and were not stored.";
    finding.severity = "HIGH";
    finding.evidence = { source: "gitleaks-json", redacted: true, ruleId: rule };
    finding.reachability = "POTENTIAL";
    return finding;
  });
}

function normalizeZap(raw: unknown, asset: AssetTarget): NormalizedScannerFinding[] {
  const sites = zapResultSchema.parse(raw).site;
  return sites.flatMap((site) => array(record(site).alerts)).map((alert) => {
    const item = record(alert);
    const rule = string(item.pluginid, 256) || "zap-alert";
    const finding = baseFinding("OWASP_ZAP", asset, rule, null, null, null, null);
    finding.title = string(item.name, 1000) || rule;
    finding.description = string(item.desc, 8000);
    finding.severity = severity(item.riskdesc, "INFO");
    finding.references = typeof item.reference === "string" ? item.reference.split("\n").filter((value) => /^https?:\/\//i.test(value)).slice(0, 20) : [];
    finding.evidence = { source: "zap-baseline-json", instances: array(item.instances).length, confidence: string(item.confidence, 100) };
    finding.reachability = "POTENTIAL";
    return finding;
  });
}

class CliScannerAdapter implements ScannerAdapter {
  id: ScannerId;
  name: string;
  installInstructions: string;
  private command: string;
  private versionArgs: string[];
  constructor(id: ScannerId) {
    const definition = scannerDefinition[id];
    this.id = id;
    this.name = definition.name;
    this.command = definition.command;
    this.versionArgs = [...definition.versionArgs];
    this.installInstructions = definition.install;
  }

  async getVersion(): Promise<string | null> { return versionFrom(this.command, this.versionArgs); }
  async checkAvailability(): Promise<ScannerAvailability> {
    const version = await this.getVersion();
    if (version) return { id: this.id, name: this.name, available: true, version, installInstructions: this.installInstructions, unavailableReason: null };
    return { id: this.id, name: this.name, available: false, version: null, installInstructions: this.installInstructions, unavailableReason: `${this.command} was not found on PATH or did not return a version.` };
  }
  async validateTarget(asset: AssetTarget): Promise<ValidatedTarget> {
    if (!asset.authorized) throw new UnsafeScanTargetError("Asset authorization is required before scanning");
    return this.id === "OWASP_ZAP" ? await validateLabUrl(asset) : await validateAssetPath(asset.targetPath);
  }
  async executeScan(target: ValidatedTarget, options: Record<string, unknown>): Promise<ProcessOutput> {
    scannerOptionSchema.parse(options);
    const availability = await this.checkAvailability();
    if (!availability.available) throw new ScannerUnavailableError(this.id, this.installInstructions);
    const tempDirectory = await mkdtemp(path.join(os.tmpdir(), "sentinelops-scan-"));
      let reportPath = this.id === "GITLEAKS" || this.id === "TRIVY_FS" || this.id === "OWASP_ZAP" ? path.join(tempDirectory, "scanner-report.json") : null;
    try {
      let args: string[];
      let command = this.command;
      let cwd = tempDirectory;
      if (this.id === "SEMGREP") {
        const rulePath = path.join(rootDir, "security-lab", "rules", "semgrep.yml");
        args = ["scan", "--config", rulePath, "--json", "--metrics", "off", "--no-git-ignore", ...(target.kind === "path" ? [target.path] : [])];
        cwd = target.kind === "path" ? target.path : cwd;
      } else if (this.id === "TRIVY_FS") {
        args = ["fs", "--format", "json", "--scanners", "vuln,misconfig,secret", "--timeout", "3m", "--cache-dir", path.join(tempDirectory, "cache"), "--output", reportPath!, target.kind === "path" ? target.path : ""];
      } else if (this.id === "OSV_SCANNER") {
        args = ["scan", "source", "--recursive", "--format", "json", target.kind === "path" ? target.path : ""];
      } else if (this.id === "GITLEAKS") {
        args = ["dir", "--redact", "--report-format", "json", "--report-path", reportPath!, "--no-banner", target.kind === "path" ? target.path : ""];
      } else if (this.id === "OWASP_ZAP") {
        const imageDigest = await hasDockerImage("ghcr.io/zaproxy/zaproxy:stable");
        if (imageDigest) {
          command = "docker";
          const volume = `${tempDirectory}:/zap/wrk:rw`;
          args = ["run", "--rm", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=1000:1000", "--memory=2g", "--cpus=2", "--pids-limit=256", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m", "--add-host=host.docker.internal:host-gateway", "--network=bridge", "--volume", volume, "ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py", "-t", target.kind === "url" ? target.url : "", "-m", "1", "-J", "/zap/wrk/scanner-report.json", "-I"];
          reportPath = path.join(tempDirectory, "scanner-report.json");
        } else {
          args = ["-t", target.kind === "url" ? target.url : "", "-m", "1", "-J", reportPath!, "-I"];
        }
      } else {
        args = [];
      }
      const result = await runScannerCommand(command, args, cwd, tempDirectory);
      return { ...result, reportPath, tempDirectory };
    } catch (error) {
      await rm(tempDirectory, { recursive: true, force: true });
      throw error;
    }
  }
  async parseResults(output: ProcessOutput): Promise<unknown[]> {
    let content = output.stdout;
    if (output.reportPath) {
      try {
        const info = await stat(output.reportPath);
        if (info.size > env.SCANNER_MAX_OUTPUT_BYTES) throw new ScannerExecutionError("Scanner report exceeded the configured output size limit");
        content = await readFile(output.reportPath, "utf8");
      } catch (error) {
        if (error instanceof ScannerExecutionError) throw error;
        if (output.exitCode !== 0) throw new ScannerExecutionError(`Scanner exited with code ${output.exitCode} and did not produce a report`);
        content = "{}";
      }
    }
    let raw: unknown;
    try { raw = JSON.parse(content || "{}") as unknown; } catch { throw new ScannerExecutionError("Scanner did not return valid JSON output"); }
    let findings: unknown[];
    if (this.id === "SEMGREP") findings = semgrepResultSchema.parse(raw).results;
    else if (this.id === "TRIVY_FS") findings = array(trivyResultSchema.parse(raw).Results);
    else if (this.id === "OSV_SCANNER") findings = osvResultSchema.parse(raw).results;
    else if (this.id === "GITLEAKS") findings = gitleaksResultsSchema.parse(raw);
    else findings = array(zapResultSchema.parse(raw).site);
    if (output.exitCode !== 0 && findings.length === 0) throw new ScannerExecutionError(`Scanner exited with code ${output.exitCode}`);
    return findings;
  }
  normalizeFindings(results: unknown[], target: ValidatedTarget, asset: AssetTarget): NormalizedScannerFinding[] {
    if (this.id === "SEMGREP") return normalizeSemgrep({ results }, target, asset);
    if (this.id === "TRIVY_FS") return normalizeTrivy({ Results: results }, target, asset).findings;
    if (this.id === "OSV_SCANNER") return normalizeOsv({ results }, target, asset).findings;
    if (this.id === "GITLEAKS") return normalizeGitleaks(results, target, asset);
    return normalizeZap({ site: results }, asset);
  }
}

class TrivyAdapter extends CliScannerAdapter {
  override async parseResults(output: ProcessOutput): Promise<unknown[]> {
    let content = output.stdout;
    if (output.reportPath) {
      const info = await stat(output.reportPath).catch(() => null);
      if (!info) throw new ScannerExecutionError(`Trivy exited with code ${output.exitCode} and did not write a report`);
      if (info.size > env.SCANNER_MAX_OUTPUT_BYTES) throw new ScannerExecutionError("Trivy report exceeded the configured output size limit");
      content = await readFile(output.reportPath, "utf8");
    }
    const raw = JSON.parse(content || "{}") as unknown;
    return [trivyResultSchema.parse(raw)];
  }
  override normalizeFindings(results: unknown[], target: ValidatedTarget, asset: AssetTarget): NormalizedScannerFinding[] {
    return normalizeTrivy(results[0], target, asset).findings;
  }
}

class OsVAdapter extends CliScannerAdapter {
  override async parseResults(output: ProcessOutput): Promise<unknown[]> {
    const raw = JSON.parse(output.stdout || "{}") as unknown;
    return [osvResultSchema.parse(raw)];
  }
  override normalizeFindings(results: unknown[], target: ValidatedTarget, asset: AssetTarget): NormalizedScannerFinding[] {
    return normalizeOsv(results[0], target, asset).findings;
  }
}

const adapters: Record<ScannerId, ScannerAdapter> = {
  SEMGREP: new CliScannerAdapter("SEMGREP"),
  TRIVY_FS: new TrivyAdapter("TRIVY_FS"),
  OSV_SCANNER: new OsVAdapter("OSV_SCANNER"),
  OWASP_ZAP: new CliScannerAdapter("OWASP_ZAP"),
  GITLEAKS: new CliScannerAdapter("GITLEAKS"),
};

export async function listScannerAvailability(): Promise<ScannerAvailability[]> {
  const native = await Promise.all(["SEMGREP", "TRIVY_FS", "OSV_SCANNER", "GITLEAKS"].map((id) => adapters[id as ScannerId].checkAvailability()));
  const zap = await adapters.OWASP_ZAP.checkAvailability();
  if (!zap.available) {
    const image = await hasDockerImage("ghcr.io/zaproxy/zaproxy:stable");
    if (image) { zap.available = true; zap.version = image; zap.unavailableReason = null; }
  }
  return [...native, zap].sort((a, b) => a.id.localeCompare(b.id));
}

export async function validateAssetForScanner(asset: AssetTarget, scanner: ScannerId): Promise<void> {
  await adapters[scanner].validateTarget(asset);
}

export async function executeScanner(asset: AssetTarget, scanner: ScannerId, options: Record<string, unknown> = {}): Promise<ScannerResult> {
  const adapter = adapters[scanner];
  const target = await adapter.validateTarget(asset);
  const availability = await adapter.checkAvailability();
  if (!availability.available && scanner === "OWASP_ZAP" && await hasDockerImage("ghcr.io/zaproxy/zaproxy:stable")) {
    availability.available = true;
  }
  if (!availability.available) throw new ScannerUnavailableError(scanner, adapter.installInstructions);
  const version = availability.version ?? (await adapter.getVersion()) ?? "version unavailable";
  const output = await adapter.executeScan(target, options);
  try {
    const raw = await adapter.parseResults(output);
    const findings = adapter.normalizeFindings(raw, target, asset);
    const packages = scanner === "TRIVY_FS" ? normalizeTrivy(raw[0], target, asset).packages : scanner === "OSV_SCANNER" ? normalizeOsv(raw[0], target, asset).packages : [];
    return { version, findings, packages, summary: `${scanner} completed with ${findings.length} findings and ${packages.length} package records` };
  } finally {
    await rm(output.tempDirectory, { recursive: true, force: true });
  }
}

export function getScannerInstructions(scanner: ScannerId): string { return scannerDefinition[scanner].install; }
export const scannerNormalizerFixtures = { normalizeSemgrep, normalizeTrivy, normalizeOsv, normalizeGitleaks, normalizeZap };
export { markScanFailed, runAuthorizedScan, scannerPersistenceConfig } from "./persist.js";
