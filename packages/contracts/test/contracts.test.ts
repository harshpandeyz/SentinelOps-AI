import { describe, expect, it } from "vitest";
import { assetInputSchema, integrationInputSchema, loginSchema } from "../src/index.js";

describe("shared request contracts", () => {
  it("accepts normalized asset inputs and rejects unknown tenant fields", () => {
    const parsed = assetInputSchema.parse({ name: "payments-api", kind: "REPOSITORY", criticality: "HIGH", environmentLabel: "prod", exposure: "INTERNET" });
    expect(parsed.owner).toBe("");
    expect(() => assetInputSchema.parse({ name: "x", kind: "REPOSITORY", criticality: "HIGH", environmentLabel: "prod", exposure: "INTERNET", workspaceId: "foreign" })).toThrow();
  });

  it("validates login and write-only integration input", () => {
    expect(loginSchema.safeParse({ email: "not-an-email", password: "x" }).success).toBe(false);
    expect(integrationInputSchema.safeParse({ enabled: true, secret: "write-only", config: { endpoint: "https://example.test" } }).success).toBe(true);
    expect(integrationInputSchema.safeParse({ enabled: true, secret: "x", unexpected: true }).success).toBe(false);
  });
});
