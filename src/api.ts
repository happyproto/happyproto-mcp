import { AdminError, errorFrom, Limiter } from "@happyview/mcp";
import type { HappyViewSession } from "@happyview/oauth-client";

export type Params = Record<string, string | number | boolean | undefined>;

/** The part of a HappyView session the API needs: DPoP-signed requests, and the key's thumbprint. */
export type ApiSession = Pick<HappyViewSession, "fetchHandler" | "dpopKeyThumbprint">;

export interface HappyProtoApiOptions {
  url: string;
  /** Loaded on first use, so the server starts, and says what's wrong, before anyone signs in. */
  session: () => Promise<ApiSession>;
  /** After a 401: whether a different session is now held, such as one from signing in again. */
  renew?: () => Promise<boolean>;
  sleep?: (ms: number) => Promise<void>;
  limiter?: Limiter;
}

const TIMEOUT_MS = 30_000;
const MAX_RETRY_AFTER_SECS = 10;

/** HappyProto's account API, `at.happyproto.*`, as the signed-in person. */
export class HappyProtoApi {
  readonly url: string;
  readonly #session: () => Promise<ApiSession>;
  readonly #renew: (() => Promise<boolean>) | undefined;
  readonly #sleep: (ms: number) => Promise<void>;
  readonly #limiter: Limiter;

  constructor(o: HappyProtoApiOptions) {
    this.url = o.url.replace(/\/+$/, "");
    this.#session = o.session;
    this.#renew = o.renew;
    this.#sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    // Not the admin clients' limiter: a ticket is fetched from inside one of their slots.
    this.#limiter = o.limiter ?? new Limiter(4);
  }

  session(): Promise<ApiSession> {
    return this.#session();
  }

  query<T = Record<string, unknown>>(nsid: string, params: Params = {}): Promise<T> {
    const search = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== undefined) search.set(k, String(v));
    const query = search.size ? `?${search}` : "";
    return this.#limiter.run(() => this.#send<T>("GET", `/xrpc/${nsid}${query}`, undefined));
  }

  procedure<T = Record<string, unknown>>(nsid: string, input: Record<string, unknown>): Promise<T> {
    return this.#limiter.run(() => this.#send<T>("POST", `/xrpc/${nsid}`, JSON.stringify(input)));
  }

  async #send<T>(method: "GET" | "POST", path: string, body: string | undefined): Promise<T> {
    let session = await this.#session();
    let renewed = false;
    for (let attempt = 0; ; attempt++) {
      let response: Response;
      try {
        response = await session.fetchHandler(`${this.url}${path}`, {
          method,
          headers: {
            accept: "application/json",
            ...(body !== undefined ? { "content-type": "application/json" } : {}),
          },
          body,
          redirect: "error",
          signal: AbortSignal.timeout(TIMEOUT_MS),
        });
      } catch (cause) {
        throw new AdminError(
          "Unavailable",
          `Couldn't reach ${this.url}: ${cause instanceof Error ? cause.message : String(cause)}`,
          undefined,
          true,
        );
      }
      const text = await response.text();
      if (response.status === 429 && attempt === 0) {
        const wait = Number(response.headers.get("retry-after") ?? "");
        if (Number.isFinite(wait) && wait >= 0 && wait <= MAX_RETRY_AFTER_SECS) {
          await this.#sleep(Math.ceil(wait) * 1000);
          continue;
        }
      }
      if (response.status === 401 && !renewed && this.#renew) {
        renewed = true;
        if (await this.#renew()) {
          session = await this.#session();
          continue;
        }
      }
      if (!response.ok) throw signInHint(errorFrom(response.status, text));
      if (text.trim() === "") return null as T;
      let value: unknown;
      try {
        value = JSON.parse(text);
      } catch {
        throw new AdminError(
          "Unavailable",
          "HappyProto answered something that isn't JSON.",
          200,
          true,
        );
      }
      // A Lua procedure's refusal arrives as 200 OK with { error, message }.
      if (
        value &&
        typeof value === "object" &&
        typeof (value as { error?: unknown }).error === "string"
      )
        throw errorFrom(400, text);
      return value as T;
    }
  }
}

function signInHint(e: AdminError): AdminError {
  if (e.code !== "AuthRequired") return e;
  return new AdminError(
    "AuthRequired",
    `${e.message} Your HappyProto session may have ended: run \`happyproto-mcp login\` again.`,
    e.status,
    false,
    e.details,
  );
}
