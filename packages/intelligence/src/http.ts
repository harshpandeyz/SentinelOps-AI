export class SourceHttpError extends Error {
  constructor(message: string, public status?: number) { super(message); }
}

const MAX_RESPONSE_BYTES = 10_000_000;
const REQUEST_TIMEOUT_MS = 20_000;

function retryDelay(response: Response | undefined, attempt: number): number {
  const retryAfter = response?.headers.get("retry-after");
  if (retryAfter) {
    const seconds = Number(retryAfter);
    if (Number.isFinite(seconds)) return Math.min(30_000, Math.max(0, seconds * 1000));
    const date = Date.parse(retryAfter);
    if (Number.isFinite(date)) return Math.min(30_000, Math.max(0, date - Date.now()));
  }
  return Math.min(8_000, 500 * (2 ** attempt));
}

async function readLimited(response: Response): Promise<string> {
  const declaredLength = Number(response.headers.get("content-length") ?? 0);
  if (declaredLength > MAX_RESPONSE_BYTES) throw new SourceHttpError(`Source response exceeded ${MAX_RESPONSE_BYTES} bytes`);
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    size += value.byteLength;
    if (size > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new SourceHttpError(`Source response exceeded ${MAX_RESPONSE_BYTES} bytes`);
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))));
}

export async function fetchJson(url: URL, options: { headers?: Record<string, string>; method?: "GET" | "POST"; body?: unknown } = {}): Promise<{ data: unknown; headers: Headers; fetchedAt: Date }> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 5; attempt += 1) {
    let response: Response | undefined;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      response = await fetch(url, {
        method: options.method ?? "GET",
        headers: { accept: "application/json", "user-agent": "SentinelOps-AI/0.1 (+https://github.com/harshpandeyz/SentinelOps-AI)", ...(options.body ? { "content-type": "application/json" } : {}), ...options.headers },
        body: options.body ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
      });
      if (response.status === 429 || response.status >= 500) {
        if (attempt < 4) { await new Promise((resolve) => setTimeout(resolve, retryDelay(response, attempt))); continue; }
        throw new SourceHttpError(`Source returned HTTP ${response.status}`, response.status);
      }
      if (!response.ok) throw new SourceHttpError(`Source returned HTTP ${response.status}`, response.status);
      const text = await readLimited(response);
      let data: unknown;
      try { data = JSON.parse(text) as unknown; } catch { throw new SourceHttpError("Source returned invalid JSON"); }
      return { data, headers: response.headers, fetchedAt: new Date() };
    } catch (error) {
      lastError = error;
      if (error instanceof SourceHttpError && error.status && error.status < 500 && error.status !== 429) throw error;
      if (attempt < 4) await new Promise((resolve) => setTimeout(resolve, retryDelay(response, attempt)));
    } finally {
      clearTimeout(timer);
    }
  }
  if (lastError instanceof Error && lastError.name === "AbortError") throw new SourceHttpError("Source request timed out after 20 seconds");
  throw lastError instanceof Error ? lastError : new SourceHttpError("Source request failed");
}

export function isoDate(value: string | null | undefined): Date | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function jsonRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

export function jsonArray(value: unknown): unknown[] { return Array.isArray(value) ? value : []; }

export function wait(ms: number): Promise<void> { return new Promise((resolve) => setTimeout(resolve, ms)); }
