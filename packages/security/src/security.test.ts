import { describe, expect, it } from "vitest";
import { decryptSecret, encryptSecret, hashPassword, hashSessionToken, safeEqual, verifyPassword } from "./index.js";

const testKey = "83f9b9a1a6d02d17cbadcc8a6a87d2e4b49389c9f99fe9af8d2d07813f145fe2";

describe("security helpers", () => {
  it("hashes and verifies passwords with Argon2id", async () => {
    const hash = await hashPassword("local-test-password");
    expect(hash).toContain("$argon2id$");
    await expect(verifyPassword(hash, "local-test-password")).resolves.toBe(true);
    await expect(verifyPassword(hash, "incorrect")).resolves.toBe(false);
  });

  it("encrypts integration secrets and never embeds plaintext", () => {
    const encrypted = encryptSecret("provider-token-do-not-return", testKey);
    expect(encrypted).not.toContain("provider-token-do-not-return");
    expect(decryptSecret(encrypted, testKey)).toBe("provider-token-do-not-return");
    expect(() => decryptSecret(encrypted, "00".repeat(32))).toThrow();
  });

  it("hashes session tokens and compares CSRF strings without early content checks", () => {
    expect(hashSessionToken("opaque-session")).toHaveLength(64);
    expect(hashSessionToken("opaque-session")).toBe(hashSessionToken("opaque-session"));
    expect(safeEqual("same", "same")).toBe(true);
    expect(safeEqual("same", "diff")).toBe(false);
    expect(safeEqual("short", "longer")).toBe(false);
  });
});
