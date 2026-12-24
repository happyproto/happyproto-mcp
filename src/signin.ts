import type { Audit, Tier } from "@happyview/mcp";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { HappyProtoApi } from "./api.ts";
import { HappyProtoClient, type SignedIn } from "./auth/client.ts";
import { createHappyProtoServer } from "./server.ts";
import { clientOf, type Settings } from "./settings.ts";
import type { SessionStorage } from "./store.ts";

export function clientFor(
  settings: Settings,
  storage: SessionStorage,
  fetchFn?: typeof fetch,
): HappyProtoClient {
  const { clientKey, clientId } = clientOf(settings);
  return new HappyProtoClient({
    instanceUrl: settings.apiUrl,
    clientKey,
    clientId,
    redirectUri: "http://127.0.0.1/oauth/callback",
    scopes: settings.oauthScope,
    storage,
    ...(fetchFn ? { fetch: fetchFn } : {}),
  });
}

/**
 * The running server's sign-in: read once, and read again when a call is
 * refused, so `happyproto-mcp login` in another terminal takes effect
 * without a restart.
 */
export class SignIn {
  readonly #client: HappyProtoClient;
  readonly #storage: SessionStorage;
  readonly #apiUrl: string;
  #signed: Promise<SignedIn> | undefined;

  constructor(client: HappyProtoClient, storage: SessionStorage, apiUrl: string) {
    this.#client = client;
    this.#storage = storage;
    this.#apiUrl = apiUrl;
  }

  current(): Promise<SignedIn> {
    if (!this.#signed) {
      const signed = this.#client.signedIn().then((s) => {
        if (!s)
          throw new Error(
            `Not signed in to ${this.#apiUrl}. Run \`happyproto-mcp login <handle>\`.`,
          );
        return s;
      });
      this.#signed = signed;
      signed.catch(() => {
        if (this.#signed === signed) this.#signed = undefined;
      });
    }
    return this.#signed;
  }

  /** Whether a different sign-in is now stored, and if so, switches to it. */
  async renew(): Promise<boolean> {
    if (!(await this.#storage.reload())) return false;
    this.#signed = undefined;
    return (await this.current().catch(() => null)) !== null;
  }
}

export interface ServeOptions {
  settings: Settings;
  storage: SessionStorage;
  tiers: ReadonlySet<Tier>;
  audit?: Audit;
  confirmInChat?: boolean;
  insecure?: boolean;
  /** For tests: how HappyProto and managed instances are reached. */
  fetch?: typeof fetch;
}

/** The MCP server, signed in from `storage`. */
export function serve(o: ServeOptions): McpServer {
  const signIn = new SignIn(
    clientFor(o.settings, o.storage, o.fetch),
    o.storage,
    o.settings.apiUrl,
  );
  const api = new HappyProtoApi({
    url: o.settings.apiUrl,
    session: async () => (await signIn.current()).session,
    renew: () => signIn.renew(),
  });
  return createHappyProtoServer({
    api,
    ticketKey: async () => {
      const s = await signIn.current();
      if (!s.ticketKeyPinned)
        throw new Error("This session has no ticket key pinned. Run `happyproto-mcp login` again.");
      return s.ticketKey;
    },
    tiers: o.tiers,
    ...(o.audit ? { audit: o.audit } : {}),
    ...(o.confirmInChat ? { confirmInChat: true } : {}),
    ...(o.insecure ? { insecure: true } : {}),
    ...(o.fetch ? { fetch: o.fetch } : {}),
  });
}
