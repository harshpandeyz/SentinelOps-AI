export class ApiError extends Error {
  constructor(public status: number, message: string, public details?: unknown) { super(message); }
}

let csrfToken: string | null = null;

export async function refreshCsrf(): Promise<string> {
  const response = await fetch("/api/auth/csrf", { credentials: "include" });
  if (!response.ok) throw new ApiError(response.status, "Could not start a secure session");
  const data = await response.json() as { token: string };
  csrfToken = data.token;
  return csrfToken;
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers = new Headers(options.headers);
  if (options.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const token = csrfToken ?? await refreshCsrf();
    headers.set("x-csrf-token", token);
  }
  const response = await fetch(path, { ...options, method, headers, credentials: "include" });
  if (response.status === 204) return undefined as T;
  const payload = await response.json().catch(() => ({})) as { error?: { message?: string; issues?: unknown[] } };
  if (!response.ok) {
    if (response.status === 401) csrfToken = null;
    throw new ApiError(response.status, payload.error?.message ?? `Request failed (${response.status})`, payload.error?.issues);
  }
  return payload as T;
}

export type PageResult<T> = { items: T[]; pagination: { page: number; pageSize: number; total: number; totalPages: number } };

export function queryString(values: Record<string, string | number | boolean | undefined | null>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  const result = params.toString();
  return result ? `?${result}` : "";
}
