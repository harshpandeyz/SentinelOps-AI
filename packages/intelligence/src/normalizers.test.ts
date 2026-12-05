import { describe, expect, it } from "vitest";
import { normalizeGhsaPage, normalizeNvdPage, normalizeOsvResults, parseEpssResponse, parseKevCatalog } from "./normalizers.js";

describe("external source parsers (explicit test fixtures only)", () => {
  it("validates NVD payload shape and normalizes a CVSS record", () => {
    const nvdFixture = { totalResults: 1, startIndex: 0, resultsPerPage: 1, vulnerabilities: [{ cve: { id: "CVE-2026-12345", published: "2026-11-01T00:00:00.000", lastModified: "2026-11-02T00:00:00.000", descriptions: [{ lang: "en", value: "Fixture description; not live intelligence." }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.8, vectorString: "CVSS:3.1/fixture" }, baseSeverity: "HIGH" }] }, references: [{ url: "https://example.invalid/fixture" }], configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:fixture:product:*:*:*:*:*:*:*:*", versionEndExcluding: "2.0" }] }] }] } }] };
    const [normalized] = normalizeNvdPage(nvdFixture);
    expect(normalized).toMatchObject({ identifier: "CVE-2026-12345", cvssScore: 8.8, severity: "HIGH", ecosystem: "CPE" });
  });

  it("preserves EPSS numeric source strings without categorizing or rounding", () => {
    const epssFixture = { status: "OK", total: 1, offset: 0, limit: 100, data: [{ cve: "CVE-2026-12345", epss: "0.000000123", percentile: "0.501234567", date: "2026-12-03" }] };
    expect(parseEpssResponse(epssFixture).data[0]).toMatchObject({ epss: "0.000000123", percentile: "0.501234567" });
  });

  it("validates CISA catalog entries and required action/date fields", () => {
    const kevFixture = { catalogVersion: "fixture-only", dateReleased: "2026-12-03T12:00:00.000Z", count: 1, vulnerabilities: [{ cveID: "CVE-2026-12345", vendorProject: "Fixture", product: "Fixture product", vulnerabilityName: "Fixture title", dateAdded: "2026-12-01", shortDescription: "Not a live record.", requiredAction: "Fixture action", dueDate: "2026-12-31", knownRansomwareCampaignUse: "Unknown", notes: "Test only" }] };
    expect(parseKevCatalog(kevFixture).vulnerabilities[0]).toMatchObject({ cveID: "CVE-2026-12345", dueDate: "2026-12-31" });
  });

  it("normalizes package-scoped OSV and GHSA fixture payloads", () => {
    const osvFixture = { vulns: [{ id: "OSV-FIXTURE-1", summary: "Fixture only", details: "Not a real advisory.", aliases: ["CVE-2026-12345"], affected: [{ package: { ecosystem: "npm", name: "fixture-pkg" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }], versions: [] }] }] };
    const ghsaFixture = [{ ghsa_id: "GHSA-2345-2345-2345", cve_id: "CVE-2026-12345", summary: "Fixture advisory", description: "Test only.", severity: "high", published_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-02T00:00:00Z", html_url: "https://github.com/advisories/GHSA-2345-2345-2345", vulnerabilities: [{ package: { ecosystem: "npm", name: "fixture-pkg" }, vulnerable_version_range: "< 2.0.0", first_patched_version: { identifier: "2.0.0" } }], references: [], cvss: { score: 8, vector_string: "CVSS:3.1/fixture" } }];
    expect(normalizeOsvResults(osvFixture, "fixture-pkg", "npm")[0]).toMatchObject({ identifier: "CVE-2026-12345", fixedVersion: "2.0.0" });
    expect(normalizeGhsaPage(ghsaFixture)[0]).toMatchObject({ identifier: "CVE-2026-12345", severity: "HIGH" });
  });
});
