import { AdminError, errorFrom, Limiter } from "@happyview/mcp";
import type { P256Key } from "./auth/keys.ts";
import { USER_AGENT } from "./version.ts";

export type Params = Record<string, string | number | boolean | undefined>;

export interface ApiSession {
  accessToken: string;
  dpopKey: P256Key;
}

export interface HappyProtoApiOptions {
  url: string;
  clientKey: string;
  /** Loaded on first use, so the server starts, and says what's wrong, before anyone signs in. */
  session: () => Promise<ApiSession>;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  limiter?: Limiter;
}

const TIMEOUT_MS = 30_000;
const MAX_RETRY_AFTER_SECS = 10;

/** HappyProto's account API, `at.happyproto.*`, as the signed-in person. */
export class HappyProtoApi {
  readonly url: string;
  readonly #o: HappyProtoApiOptions;
  readonly #fetch: typeof fetch;
  readonly #sleep: (ms: number) => Promise<void>;
  readonly #limiter: Limiter;
  #nonce: string | null = null;

  constructor(o: HappyProtoApiOptions) {
    this.url = o.url.replace(/\/+$/, "");
    this.#o = o;
    this.#fetch = o.fetch ?? fetch;
    this.#sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    // Not the admin clients' limiter: a ticket is fetched from inside one of their slots.
    this.#limiter = o.limiter ?? new Limiter(4);
  }

  session(): Promise<ApiSession> {
    return this.#o.session();
  }

  query<T = Record<string, unknown>>(nsid: string, params: Params = {}): Promise<T> {
    const url = new URL(`${this.url}/xrpc/${nsid}`);
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined) url.searchParams.set(k, String(v));
    }
    return this.#limiter.run(() => this.#send<T>("GET", url, undefined));
  }

  procedure<T = Record<string, unknown>>(nsid: string, input: Record<string, unknown>): Promise<T> {
    const url = new URL(`${this.url}/xrpc/${nsid}`);
    return this.#limiter.run(() => this.#send<T>("POST", url, JSON.stringify(input)));
  }

  async #send<T>(method: "GET" | "POST", url: URL, body: string | undefined): Promise<T> {
    const session = await this.#o.session();
    let retried = false;
    let renonced = false;
    for (;;) {
      const headers: Record<string, string> = {
        authorization: `DPoP ${session.accessToken}`,
        dpop: await session.dpopKey.proof(method, url.toString(), session.accessToken, this.#nonce),
        "x-client-key": this.#o.clientKey,
        "user-agent": USER_AGENT,
        accept: "application/json",
      };
      if (body !== undefined) headers["content-type"] = "application/json";
      let response: Response;
      try {
        response = await this.#fetch(url, {
          method,
          headers,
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
      const nonce = response.headers.get("dpop-nonce");
      if (nonce !== null) this.#nonce = nonce;
      const text = await response.text();

      if (response.status === 401 && !renonced && nonce !== null && /use_dpop_nonce/.test(text)) {
        renonced = true;
        continue;
      }
      if (response.status === 429 && !retried) {
        const wait = Number(response.headers.get("retry-after") ?? "");
        if (Number.isFinite(wait) && wait >= 0 && wait <= MAX_RETRY_AFTER_SECS) {
          retried = true;
          await this.#sleep(Math.ceil(wait) * 1000);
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
