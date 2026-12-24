import { USER_AGENT } from "../version.ts";

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  /** Seconds. */
  timeout?: number;
  /** Only requests that carry no credentials may follow a redirect. */
  follow?: boolean;
}

export type Fetch = typeof globalThis.fetch;

export class HttpError extends Error {}

/** fetch with a user agent and a timeout. */
export async function request(
  url: string,
  o: RequestOptions = {},
  fetchFn: Fetch = fetch,
): Promise<Response> {
  return fetchFn(url, {
    method: o.method ?? "GET",
    headers: { "user-agent": USER_AGENT, ...o.headers },
    ...(o.body !== undefined ? { body: o.body } : {}),
    redirect: o.follow ? "follow" : "error",
    signal: AbortSignal.timeout((o.timeout ?? 30) * 1000),
  });
}

export function transportError(e: unknown): string {
  if (e instanceof Error) {
    if (e.name === "TimeoutError") return "it took too long to answer";
    const cause = (e as { cause?: unknown }).cause;
    return cause instanceof Error ? cause.message : e.message;
  }
  return String(e);
}

export async function jsonOf(resp: Response): Promise<Record<string, unknown> | undefined> {
  try {
    const v: unknown = await resp.json();
    return v && typeof v === "object" && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

export const str = (o: Record<string, unknown> | undefined, name: string): string | undefined =>
  typeof o?.[name] === "string" ? (o[name] as string) : undefined;
