import { describe, expect, it } from "vitest";
import { workerStatusFromHeartbeat } from "./status.js";

describe("worker heartbeat status", () => {
  it("reports stopped when no live worker heartbeat exists", () => {
    expect(workerStatusFromHeartbeat(null)).toBe("stopped");
  });

  it("reports ready only for a recent, valid heartbeat", () => {
    const now = Date.now();
    expect(workerStatusFromHeartbeat(new Date(now - 1000).toISOString(), now)).toBe("ready");
    expect(workerStatusFromHeartbeat(new Date(now - 20_000).toISOString(), now)).toBe("stopped");
    expect(workerStatusFromHeartbeat("invalid", now)).toBe("unknown");
  });
});
