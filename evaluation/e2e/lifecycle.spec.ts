import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

const root = process.cwd();
const fixturePath = path.join(root, "security-lab", "fixtures", "prompt3-lifecycle-e2e");
const screenshots = path.join(root, "docs", "screenshots");
const username = process.env.DEMO_ADMIN_EMAIL ?? "admin@sentinelops.local";
const password = process.env.DEMO_ADMIN_PASSWORD ?? "SentinelDemo-ChangeMe-2026!";

async function api<T>(page: Page, url: string, method = "GET", body?: unknown): Promise<T> {
  return page.evaluate(async ({ url, method, body }) => {
    let csrf = "";
    if (!["GET", "HEAD"].includes(method)) {
      const csrfResponse = await fetch("/api/auth/csrf", { credentials: "include" });
      if (!csrfResponse.ok) throw new Error(`CSRF setup failed: ${csrfResponse.status}`);
      csrf = (await csrfResponse.json() as { token: string }).token;
    }
    const response = await fetch(url, {
      method,
      credentials: "include",
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...(csrf ? { "x-csrf-token": csrf } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const payload = await response.json().catch(() => null) as T | { error?: { message?: string } } | null;
    if (!response.ok) throw new Error(`${method} ${url} returned ${response.status}: ${(payload as { error?: { message?: string } } | null)?.error?.message ?? "request failed"}`);
    return payload as T;
  }, { url, method, body });
}

async function signIn(page: Page) {
  await page.goto("/login");
  await page.getByLabel("Email address").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Command Center" })).toBeVisible();
}

async function waitForNoOverflow(page: Page, route: string) {
  const dimensions = await page.evaluate(() => ({
    width: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
    layout: Object.fromEntries([".main-column", ".main-content", ".page-stack", ".bottom-grid"].map((selector) => {
      const element = document.querySelector<HTMLElement>(selector);
      if (!element) return [selector, null];
      const rect = element.getBoundingClientRect();
      return [selector, { left: Math.round(rect.left), right: Math.round(rect.right), width: Math.round(rect.width), columns: getComputedStyle(element).gridTemplateColumns }];
    })),
    overflowingElements: [...document.querySelectorAll<HTMLElement>("body *")]
      .map((element) => ({ element: element.tagName, className: typeof element.className === "string" ? element.className : "", left: Math.round(element.getBoundingClientRect().left), right: Math.round(element.getBoundingClientRect().right), width: Math.round(element.getBoundingClientRect().width), text: element.innerText?.slice(0, 60) ?? "" }))
      .filter((element) => element.right > document.documentElement.clientWidth + 1)
      .slice(0, 6),
  }));
  expect(dimensions.scrollWidth, `page overflow at ${dimensions.width}px on ${route}: ${JSON.stringify(dimensions.layout)}; ${JSON.stringify(dimensions.overflowingElements)}`).toBeLessThanOrEqual(dimensions.width + 1);
}

async function checkA11y(page: Page, label: string) {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const summary = results.violations.flatMap((violation) => violation.nodes.map((node) => ({
    rule: violation.id,
    selector: node.target.join(" "),
    contrast: node.any.find((check) => check.id === "color-contrast")?.data,
    html: node.html.slice(0, 180),
  })));
  expect(summary, `${label}: ${JSON.stringify(summary)}`).toEqual([]);
}

test("authenticated lifecycle, all screens, accessibility, responsive layouts, and evidence screenshots", async ({ page }) => {
  test.setTimeout(600_000);
  await mkdir(screenshots, { recursive: true });
  await mkdir(path.join(fixturePath, "src"), { recursive: true });
  const vulnerableSource = `// Synthetic evaluation fixture. Remediate only after human approval.\nexport function evaluateFixtureInput(input) {\n  return eval(input);\n}\n`;
  const fixedSource = `// Synthetic evaluation fixture. Human remediation applied after approval.\nexport function evaluateFixtureInput(input) {\n  return String(input ?? "");\n}\n`;
  await writeFile(path.join(fixturePath, "README.md"), "# Synthetic Prompt 3 lifecycle fixture\n\nThis isolated fixture contains a deliberately insecure eval call. The Playwright lifecycle test changes only this fixture after a human approval action, then verifies it with a real Semgrep scan. It is not application or customer code.\n");
  await writeFile(path.join(fixturePath, "src", "insecure.js"), vulnerableSource);

  const browserErrors: string[] = [];
  page.on("pageerror", (error) => browserErrors.push(error.message));
  await signIn(page);

  const screens = [
    ["/", "Command Center"],
    ["/vulnerabilities", "Vulnerability Intelligence"],
    ["/threat-intelligence", "Threat Intelligence"],
    ["/assets", "Asset Inventory"],
    ["/scanning", "Security Scanning"],
    ["/investigations", "Investigation Center"],
    ["/remediation", "Remediation Center"],
    ["/evaluation", "Evaluation Center"],
    ["/audit", "Audit Center"],
    ["/integrations", "Integrations & Settings"],
  ] as const;
  for (const [route, heading] of screens) {
    await page.goto(route);
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
    await checkA11y(page, route);
    if (route === "/") await page.screenshot({ path: path.join(screenshots, "command-center.png"), fullPage: true });
    if (route === "/vulnerabilities") await page.screenshot({ path: path.join(screenshots, "vulnerabilities.png"), fullPage: true });
    if (route === "/evaluation") await page.screenshot({ path: path.join(screenshots, "evaluation-center.png"), fullPage: true });
  }

  for (const width of [390, 768, 1440]) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 1024 });
    for (const [route] of screens) {
      await page.goto(route);
      await waitForNoOverflow(page, route);
    }
  }
  await page.setViewportSize({ width: 1440, height: 1000 });

  const marker = `Prompt 3 E2E ${new Date().toISOString()}`;
  await page.goto("/assets");
  await page.getByRole("button", { name: "Add asset" }).click();
  await page.getByLabel("Asset name").fill(marker);
  await page.getByLabel("Owner").fill("SentinelOps E2E");
  await page.getByLabel("Environment").fill("synthetic-evaluation");
  await page.getByLabel("Registered local scan path").fill(fixturePath);
  await page.getByRole("button", { name: "Add asset" }).last().click();
  await expect(page.getByText(marker, { exact: true })).toBeVisible();

  const row = page.getByRole("row").filter({ hasText: marker });
  await row.locator("summary").click();
  await page.getByRole("button", { name: "Authorize for scans" }).click();
  await expect.poll(async () => {
    const response = await api<{ items: Array<{ name: string; authorized: boolean }> }>(page, "/api/assets?page=1&pageSize=100");
    return response.items.find((item) => item.name === marker)?.authorized ?? false;
  }).toBe(true);
  const assets = await api<{ items: Array<{ id: string; name: string; authorized: boolean }> }>(page, "/api/assets?page=1&pageSize=100");
  const asset = assets.items.find((item) => item.name === marker);
  expect(asset?.authorized).toBe(true);
  expect(asset?.id).toBeTruthy();

  await page.goto("/scanning");
  await page.getByLabel("Select authorized asset").selectOption(asset!.id);
  await page.getByLabel("Select scanner").selectOption("SEMGREP");
  await expect(page.getByRole("button", { name: "Start scan" })).toBeEnabled();
  await page.getByRole("button", { name: "Start scan" }).click();
  const scan = await expect.poll(async () => {
    const response = await api<{ items: Array<{ id: string; status: string; findingCount: number }> }>(page, `/api/scans?assetId=${encodeURIComponent(asset!.id)}&page=1&pageSize=10`);
    return response.items.find((item) => item.status === "COMPLETED") ?? null;
  }, { timeout: 120_000, message: "Semgrep scan should complete and persist findings" }).toBeTruthy().then(async () => {
    const response = await api<{ items: Array<{ id: string; status: string; findingCount: number }> }>(page, `/api/scans?assetId=${encodeURIComponent(asset!.id)}&page=1&pageSize=10`);
    return response.items.find((item) => item.status === "COMPLETED")!;
  });
  expect(scan.findingCount).toBeGreaterThan(0);
  const scanDetail = await api<{ findings: Array<{ id: string }> }>(page, `/api/scans/${scan.id}`);
  expect(scanDetail.findings.length).toBeGreaterThan(0);
  const risk = await api<{ id: string; formula: string }>(page, `/api/findings/${scanDetail.findings[0]!.id}/risk`, "POST", {});
  expect(risk.id).toBeTruthy();
  expect(risk.formula).toContain("custom");

  const startTime = Date.now();
  await page.goto("/investigations");
  await page.getByLabel("Investigation asset").selectOption(asset!.id);
  await page.getByLabel("Investigation scanner").selectOption("SEMGREP");
  await page.getByRole("button", { name: "Start", exact: true }).click();
  const investigation = await expect.poll(async () => {
    const response = await api<{ items: Array<{ id: string; title: string; workflowState: string; createdAt: string }> }>(page, "/api/investigations?page=1&pageSize=50");
    return response.items.find((item) => item.title.includes(marker) && new Date(item.createdAt).getTime() >= startTime) ?? null;
  }, { timeout: 180_000, message: "Investigation should reach its human approval checkpoint" }).toMatchObject({ workflowState: "AWAITING_APPROVAL" }).then(async () => {
    const response = await api<{ items: Array<{ id: string; title: string; workflowState: string }> }>(page, "/api/investigations?page=1&pageSize=50");
    return response.items.find((item) => item.title.includes(marker))!;
  });
  const investigationDetail = await api<{ workflowState: string; agentRuns: Array<{ events: Array<{ eventType: string }> }> }>(page, `/api/investigations/${investigation.id}`);
  expect(investigationDetail.agentRuns.flatMap((run) => run.events).some((event) => event.eventType === "tool.call")).toBe(true);
  expect(investigationDetail.agentRuns.flatMap((run) => run.events).some((event) => event.eventType === "state.transition")).toBe(true);

  await page.goto("/investigations");
  await page.getByRole("button", { name: new RegExp(marker) }).click();
  await expect(page.getByText("PERSISTED EVENT TIMELINE")).toBeVisible();
  await page.screenshot({ path: path.join(screenshots, "investigation-timeline.png"), fullPage: true });

  const tickets = await api<{ items: Array<{ id: string; title: string; status: string; verificationStatus: string; finding: { asset: { name: string } } | null; approvals: Array<{ id: string; status: string }> }> }>(page, "/api/remediation-tickets?page=1&pageSize=50");
  const ticket = tickets.items.find((item) => item.finding?.asset.name === marker);
  expect(ticket, "investigation creates an internal remediation ticket").toBeTruthy();
  const approval = ticket!.approvals.find((item) => item.status === "PENDING");
  expect(approval, "a human approval is pending").toBeTruthy();

  await page.goto("/remediation");
  const ticketRow = page.getByRole("row").filter({ hasText: marker });
  await expect(ticketRow.getByRole("button", { name: "Approve" })).toBeVisible();
  await page.screenshot({ path: path.join(screenshots, "remediation-center.png"), fullPage: true });
  await ticketRow.getByRole("button", { name: "Approve" }).click();
  await writeFile(path.join(fixturePath, "src", "insecure.js"), fixedSource);

  await expect.poll(async () => {
    const state = await api<{ workflowState: string }>(page, `/api/investigations/${investigation.id}`);
    const currentTickets = await api<{ items: Array<{ id: string; status: string; verificationStatus: string }> }>(page, "/api/remediation-tickets?page=1&pageSize=50");
    const current = currentTickets.items.find((item) => item.id === ticket!.id);
    return { workflowState: state.workflowState, status: current?.status, verificationStatus: current?.verificationStatus };
  }, { timeout: 180_000, message: "Human approval should resume the agent, verify the patched fixture, and resolve the investigation" }).toEqual({ workflowState: "RESOLVED", status: "COMPLETED", verificationStatus: "VERIFIED" });

  const audit = await api<{ items: Array<{ action: string; summary: string }> }>(page, "/api/audit-events?page=1&pageSize=100");
  const lifecycleActions = audit.items.map((event) => event.action);
  for (const action of ["asset.create", "asset.authorize", "scanner.scan.queued", "risk.assessment.created", "investigation.start", "approval.approve"]) {
    expect(lifecycleActions, `audit action ${action}`).toContain(action);
  }

  const report = {
    source: "Playwright end-to-end execution",
    environmentLabel: "synthetic-evaluation",
    result: "passed",
    assetId: asset!.id,
    scanId: scan.id,
    persistedFindingCount: scan.findingCount,
    riskAssessmentId: risk.id,
    investigationId: investigation.id,
    ticketId: ticket!.id,
    approvalId: approval!.id,
    finalWorkflowState: "RESOLVED",
    finalTicketStatus: "COMPLETED",
    finalVerificationStatus: "VERIFIED",
    auditActions: lifecycleActions.filter((action) => ["asset.create", "asset.authorize", "scanner.scan.queued", "risk.assessment.created", "investigation.start", "approval.approve"].includes(action)),
    screenshotPaths: ["docs/screenshots/command-center.png", "docs/screenshots/vulnerabilities.png", "docs/screenshots/investigation-timeline.png", "docs/screenshots/remediation-center.png", "docs/screenshots/evaluation-center.png"],
  };
  await mkdir(path.join(root, "evaluation", "reports"), { recursive: true });
  await writeFile(path.join(root, "evaluation", "reports", "e2e-lifecycle.json"), `${JSON.stringify(report, null, 2)}\n`);
  expect(browserErrors, "browser console exceptions").toEqual([]);
});
