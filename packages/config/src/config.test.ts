import { describe, expect, it } from "vitest";
import { env } from "./index.js";

describe("validated local environment", () => {
  it("provides the API, database, Redis, and demo identity settings", () => {
    expect(env.API_PORT).toBeGreaterThan(0);
    expect(env.DATABASE_URL).toContain("postgresql://");
    expect(env.REDIS_URL).toContain("redis://");
    expect(env.DEMO_ADMIN_EMAIL).toContain("@");
  });
});
