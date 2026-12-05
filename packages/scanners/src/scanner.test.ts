import { randomUUID } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, rm, symlink } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { env, rootDir } from "@sentinel/config";
import { scannerNormalizerFixtures, validateAssetForScanner, validateAssetPath, validateLabUrl, runScannerCommand, type AssetTarget } from "./index.js";

const fixtureRoot = path.join(rootDir, "security-lab", "fixtures");
const fixtureTarget = path.join(fixtureRoot, "vulnerable-project");
const asset: AssetTarget = { id: "fixture-asset", name: "fixture-vulnerable-project", kind: "REPOSITORY", authorized: true, targetPath: fixtureTarget, targetUrl: null, labApproved: false, environmentLabel: "fixture" };
const tempDirs: string[] = [];

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "sentinelops-scanner-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => { await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))); });

describe("scanner target safety", () => {
  it("rejects traversal and directories outside configured scan roots", async () => {
    await expect(validateAssetPath(path.resolve(fixtureRoot, "..", "..", "README.md"))).rejects.toThrow(/outside configured scan roots/);
  });

  it("rejects symlinks that resolve outside allowed roots", async () => {
    const outside = await tempDir();
    const linkPath = path.join(fixtureRoot, `symlink-escape-fixture-${randomUUID()}`);
    await symlink(outside, linkPath);
    try { await expect(validateAssetPath(linkPath)).rejects.toThrow(/symlink outside/); }
    finally { await rm(linkPath, { force: true }); }
  });

  it("rejects nested symlinks that could escape an otherwise allowed target", async () => {
    const outside = await tempDir();
    const target = await mkdtemp(path.join(fixtureRoot, "scanner-nested-symlink-test-"));
    const linkPath = path.join(target, "linked-outside");
    await symlink(outside, linkPath);
    try { await expect(validateAssetPath(target)).rejects.toThrow(/symbolic link/); }
    finally { await rm(target, { recursive: true, force: true }); }
  });

  it("rejects unauthorized assets before running a scanner", async () => {
    await expect(validateAssetForScanner({ ...asset, authorized: false }, "SEMGREP")).rejects.toThrow(/authorization/);
  });

  it("refuses non-lab DAST targets, even when the asset is marked lab-approved", async () => {
    await expect(validateLabUrl({ ...asset, kind: "APPLICATION", targetUrl: "https://example.com", labApproved: true })).rejects.toThrow(/exactly match/);
  });

  it("accepts only a real directory under an allowed root", async () => {
    await expect(validateAssetPath(fixtureTarget)).resolves.toMatchObject({ kind: "path", relativePath: "vulnerable-project" });
  });
});

describe("scanner process limits and fixture normalizers", () => {
  it("kills a hung child process at the configured timeout", async () => {
    const dir = await tempDir();
    await expect(runScannerCommand(process.execPath, ["-e", "setTimeout(() => {}, 5000)"], dir, dir, 50)).rejects.toThrow(/execution timeout/);
  });

  it("kills a child when its output exceeds the configured cap", async () => {
    const dir = await tempDir();
    await expect(runScannerCommand(process.execPath, ["-e", `process.stdout.write('x'.repeat(${env.SCANNER_MAX_OUTPUT_BYTES + 1}))`], dir, dir, 10000)).rejects.toThrow(/output exceeded/);
  }, 15000);

  it("normalizes fixture reports and never stores fixture secret values", () => {
    const fakeSecret = "ghp_123456789012345678901234567890123456";
    const gitleaks = scannerNormalizerFixtures.normalizeGitleaks([{ RuleID: "fixture-token", File: "src/insecure.js", StartLine: 6, Fingerprint: "fixture-fingerprint", Secret: fakeSecret, Match: fakeSecret }], { kind: "path", path: fixtureTarget, relativePath: "vulnerable-project" }, asset);
    expect(JSON.stringify(gitleaks)).not.toContain(fakeSecret);
    expect(gitleaks[0]).toMatchObject({ severity: "HIGH", evidence: { redacted: true } });
    const semgrep = scannerNormalizerFixtures.normalizeSemgrep({ results: [{ check_id: "fixture.eval", path: path.join(fixtureTarget, "src/insecure.js"), start: { line: 3 }, end: { line: 3 }, extra: { message: "Fixture rule matched", severity: "ERROR", metadata: { cwe: "CWE-95" } } }] }, { kind: "path", path: fixtureTarget, relativePath: "vulnerable-project" }, asset);
    expect(semgrep[0]).toMatchObject({ severity: "HIGH", filePath: "src/insecure.js", reachability: "POTENTIAL" });
    const prefixedRule = scannerNormalizerFixtures.normalizeSemgrep({ results: [{ check_id: "Users.example.SentinelOps.security-lab.rules.sentinelops.fixture.untrusted-eval", path: path.join(fixtureTarget, "src/insecure.js"), start: { line: 3 }, end: { line: 3 }, extra: { message: "Fixture rule matched", severity: "ERROR", metadata: {} } }] }, { kind: "path", path: fixtureTarget, relativePath: "vulnerable-project" }, asset);
    expect(prefixedRule[0]?.ruleId).toBe("sentinelops.fixture.untrusted-eval");
    const trivy = scannerNormalizerFixtures.normalizeTrivy({ Results: [{ Target: "package-lock.json", Type: "npm", Vulnerabilities: [{ VulnerabilityID: "CVE-2026-12345", PkgName: "fixture-pkg", InstalledVersion: "1.0.0", FixedVersion: "1.0.1", Severity: "HIGH", PrimaryURL: "https://example.invalid/advisory" }], Secrets: [{ RuleID: "fixture-secret", Title: "Fixture token", StartLine: 5, Match: fakeSecret, Secret: fakeSecret }] }] }, { kind: "path", path: fixtureTarget, relativePath: "vulnerable-project" }, asset);
    expect(trivy.findings.map((finding) => finding.ruleId)).toContain("CVE-2026-12345");
    expect(JSON.stringify(trivy.findings)).not.toContain(fakeSecret);
  });
});
