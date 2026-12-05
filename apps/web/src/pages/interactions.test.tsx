import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { Assets } from "./Assets";
import { Vulnerabilities } from "./Vulnerabilities";
import { ToastProvider } from "../components/ui";

function renderPage(node: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false }, mutations: { retry: false } } });
  return render(<QueryClientProvider client={client}><ToastProvider><MemoryRouter>{node}</MemoryRouter></ToastProvider></QueryClientProvider>);
}

function jsonResponse(body: unknown, status = 200): Response {
  return { ok: status >= 200 && status < 300, status, json: async () => body } as Response;
}

afterEach(() => vi.unstubAllGlobals());

describe("screen filters and asset form", () => {
  it("sends vulnerability search and severity filters to the API", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url);
      return jsonResponse({ items: [], pagination: { page: 1, pageSize: 12, total: 0, totalPages: 0 } });
    }));
    const user = userEvent.setup();
    renderPage(<Vulnerabilities />);
    await screen.findByRole("heading", { name: "Vulnerability Intelligence" });
    await user.selectOptions(screen.getByLabelText("Filter by severity"), "HIGH");
    await waitFor(() => expect(calls.some((url) => url.includes("severity=HIGH"))).toBe(true));
    await user.type(screen.getByLabelText("Search vulnerabilities"), "SYNTHETIC");
    await waitFor(() => expect(calls.some((url) => url.includes("search=SYNTHETIC"))).toBe(true));
  });

  it("renders exact EPSS probability and percentile values with KEV status", async () => {
    const record = { id: "test-fixture-vulnerability", cveId: "CVE-2099-00001", title: "Synthetic UI fixture", description: "UI test data only", severity: "HIGH", cvssScore: 8.1, epssScore: 0.012345678, epssScoreRaw: "0.012345678", epssPercentileRaw: "0.876543210", epssAsOf: "2099-01-01T00:00:00.000Z", epssHistory: [], kev: true, ecosystem: "npm", packageName: "test-fixture-package", affectedVersions: "1.0.0", fixedVersion: null, affectedAssets: 0, firstDiscoveredAt: "2099-01-01T00:00:00.000Z", lastUpdatedAt: "2099-01-01T00:00:00.000Z", status: "OPEN", source: "test-fixture", environmentLabel: "test-fixture" };
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ items: [record], pagination: { page: 1, pageSize: 12, total: 1, totalPages: 1 } })));
    renderPage(<Vulnerabilities />);
    expect(await screen.findByText("0.012345678")).toBeInTheDocument();
    expect(screen.getByText("Percentile 0.876543210")).toBeInTheDocument();
    expect(screen.getByText("Known exploited")).toBeInTheDocument();
  });

  it("submits an asset through the create form", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, init });
      if (url === "/api/auth/csrf") return jsonResponse({ token: "test-csrf-token" });
      if (url === "/api/assets" && init?.method === "POST") return jsonResponse({ id: "created-asset", name: "new-service", kind: "APPLICATION", owner: "Platform", criticality: "HIGH", environmentLabel: "staging", exposure: "INTERNET", authorized: false, authorizedAt: null, lastScanAt: null, riskScore: 0, vulnerabilityCount: 0, source: "user-created", createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }, 201);
      return jsonResponse({ items: [], pagination: { page: 1, pageSize: 12, total: 0, totalPages: 0 } });
    }));
    const user = userEvent.setup();
    renderPage(<Assets role="admin" />);
    await user.click(await screen.findByRole("button", { name: /Add asset/ }));
    const dialog = screen.getByRole("dialog", { name: "Add asset" });
    await user.type(within(dialog).getByLabelText("Asset name"), "new-service");
    await user.selectOptions(within(dialog).getByLabelText("Asset type"), "APPLICATION");
    await user.selectOptions(within(dialog).getByLabelText("Criticality"), "HIGH");
    await user.type(within(dialog).getByLabelText("Owner"), "Platform");
    await user.clear(within(dialog).getByLabelText("Environment"));
    await user.type(within(dialog).getByLabelText("Environment"), "staging");
    await user.selectOptions(within(dialog).getByLabelText("Exposure"), "INTERNET");
    await user.click(within(dialog).getByRole("button", { name: "Add asset" }));
    await waitFor(() => expect(calls.some(({ url, init }) => url === "/api/assets" && init?.method === "POST")).toBe(true));
    const submitted = JSON.parse(calls.find(({ url, init }) => url === "/api/assets" && init?.method === "POST")!.init!.body as string);
    expect(submitted).toMatchObject({ name: "new-service", kind: "APPLICATION", owner: "Platform", criticality: "HIGH", environmentLabel: "staging", exposure: "INTERNET" });
    expect(await screen.findByText("Asset new-service added")).toBeInTheDocument();
  });
});
