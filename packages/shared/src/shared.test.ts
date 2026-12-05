import { describe, expect, it } from "vitest";
import { clampPage, formatDate } from "./index.js";

describe("shared presentation helpers", () => {
  it("clamps pagination values to the available range", () => {
    expect(clampPage(0, 3)).toBe(1);
    expect(clampPage(8, 3)).toBe(3);
    expect(clampPage(2, 3)).toBe(2);
  });

  it("formats valid dates and treats missing or invalid dates honestly", () => {
    expect(formatDate("not-a-date")).toBe("—");
    expect(formatDate(null)).toBe("—");
    expect(formatDate(new Date("2026-01-15T00:00:00.000Z"))).toContain("2026");
  });
});
