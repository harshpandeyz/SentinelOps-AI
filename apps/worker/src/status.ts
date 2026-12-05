export type WorkerStatus = "ready" | "stopped" | "unknown";

export function workerStatusFromHeartbeat(heartbeat: string | null, now = Date.now(), ttlMs = 15_000): WorkerStatus {
  if (!heartbeat) return "stopped";
  const timestamp = Date.parse(heartbeat);
  if (!Number.isFinite(timestamp)) return "unknown";
  return now - timestamp <= ttlMs && now >= timestamp ? "ready" : "stopped";
}
