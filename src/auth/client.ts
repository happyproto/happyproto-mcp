import {
  type HappyViewSession,
  jwkThumbprint,
  type RegisterSessionParams,
  SESSION_PIN_LXM,
} from "@happyview/oauth-client";
import { HappyViewNodeClient, type HappyViewNodeClientOptions } from "@happyview/oauth-client-node";
import { keyProof, P256Key } from "./keys.ts";

const TICKET_KEY = "happyproto-mcp:ticket-key";
const PINNED = "happyproto-mcp:ticket-key-pinned";
const SIGNED_IN = "happyproto-mcp:did";

export interface SignedIn {
  session: HappyViewSession;
  ticketKey: P256Key;
  ticketKeyPinned: boolean;
}

/**
 * The HappyView OAuth client, pinning a fresh ticket key to each session it
 * registers so HappyProto issues management tickets bound to that key.
 */
export class HappyProtoClient extends HappyViewNodeClient {
  readonly #instanceUrl: string;
  readonly #storage: HappyViewNodeClientOptions["storage"];
  #pending: P256Key | undefined;
  /** The `sub` of the last token response, to check it names the account signing in. */
  #tokenSub: string | undefined;

  constructor(options: HappyViewNodeClientOptions) {
    const base = options.fetch ?? fetch;
    const watched = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const response = await base(input, init);
      if (
        init?.method === "POST" &&
        response.ok &&
        String(init.body ?? "").includes("grant_type=authorization_code")
      ) {
        const tokens = (await response
          .clone()
          .json()
          .catch(() => ({}))) as { sub?: unknown };
        this.#tokenSub = typeof tokens.sub === "string" ? tokens.sub : undefined;
      }
      return response;
    }) as typeof fetch;
    super({ ...options, fetch: watched });
    this.#instanceUrl = options.instanceUrl.replace(/\/+$/, "");
    this.#storage = options.storage;
  }

  override async registerSession(params: RegisterSessionParams): Promise<HappyViewSession> {
    const sub = this.#tokenSub;
    this.#tokenSub = undefined;
    if (sub !== params.did)
      throw new Error(
        `The PDS issued a token for ${sub ?? "no account"} instead of ${params.did}. Nothing was saved.`,
      );
    const ticketKey = await P256Key.generate();
    this.#pending = ticketKey;
    const dpopJkt = await jwkThumbprint(params.dpopKey);
    return super.registerSession({
      ...params,
      ticketKeyProof: await keyProof(ticketKey, this.#instanceUrl, SESSION_PIN_LXM, dpopJkt),
    });
  }

  /** The authorization server a sign-in in progress went to, to check the response's `iss` against. */
  async pendingIssuer(state: string): Promise<string | undefined> {
    const raw = await this.#storage.get(`pending-auth:${state}`);
    if (!raw) return undefined;
    const issuer: unknown = (JSON.parse(raw) as { issuer?: unknown }).issuer;
    return typeof issuer === "string" ? issuer : undefined;
  }

  /** Drops what a sign-in in progress stored, whether or not it finished. */
  async forgetPending(state: string): Promise<void> {
    const raw = await this.#storage.get(`pending-auth:${state}`);
    const authUrl: unknown = raw ? (JSON.parse(raw) as { authUrl?: unknown }).authUrl : undefined;
    if (typeof authUrl === "string") await this.#storage.delete(`pending-auth-url:${authUrl}`);
    await this.#storage.delete(`pending-auth:${state}`);
  }

  /** After `callback`: keeps the ticket key the session was registered with. */
  async keep(session: HappyViewSession): Promise<SignedIn> {
    const ticketKey = this.#pending;
    this.#pending = undefined;
    if (!ticketKey) throw new Error("no ticket key was made for this sign-in");
    const pinned = session.ticketPin === "pinned";
    await this.#storage.set(TICKET_KEY, JSON.stringify(ticketKey.toJwk()));
    await this.#storage.set(PINNED, String(pinned));
    await this.#storage.set(SIGNED_IN, session.did);
    return { session, ticketKey, ticketKeyPinned: pinned };
  }

  /** The stored sign-in, or null when there's none. */
  async signedIn(): Promise<SignedIn | null> {
    const did = await this.#storage.get(SIGNED_IN);
    const jwk = await this.#storage.get(TICKET_KEY);
    if (!did || !jwk) return null;
    return {
      session: await this.restore(did),
      ticketKey: await P256Key.fromJwk(JSON.parse(jwk)),
      ticketKeyPinned: (await this.#storage.get(PINNED)) === "true",
    };
  }
}
