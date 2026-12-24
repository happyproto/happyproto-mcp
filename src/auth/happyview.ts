// From hpy (src/atproto/happyview.ts): the HappyView half of signing in. HappyView
// provisions the DPoP key, signs client assertions, and holds the session.
import { AuthError } from "./errors.ts";
import { type Fetch, jsonOf, request, str, transportError } from "./http.ts";
import { P256Key } from "./keys.ts";

export interface Provision {
  provisionId: string;
  dpopKey: P256Key;
}

export interface SessionRegistration {
  provisionId: string;
  pkceVerifier: string;
  did: string;
  accessToken: string;
  refreshToken: string | null;
  expiresAt: string;
  scopes: string;
  pdsUrl: string;
  issuer: string;
  /** A key proof by the ticket key, so HappyProto pins it to this session. */
  ticketKeyProof: string;
}

/** The method a ticket key proof names when it's pinned at registration. */
export const SESSION_PIN_LXM = "happyview.oauth.registerSession";
export const KEY_PROOF_TYP = "hv-key-proof+jwt";

export class HappyViewAuth {
  readonly base: string;
  readonly clientKey: string;
  readonly #fetch: Fetch;

  constructor(base: string, clientKey: string, fetchFn: Fetch = fetch) {
    this.base = base.replace(/\/+$/, "");
    this.clientKey = clientKey;
    this.#fetch = fetchFn;
  }

  async #post(what: string, path: string, body: Record<string, unknown>) {
    let resp: Response;
    try {
      resp = await request(
        `${this.base}${path}`,
        {
          method: "POST",
          headers: { "content-type": "application/json", "x-client-key": this.clientKey },
          body: JSON.stringify(body),
        },
        this.#fetch,
      );
    } catch (e) {
      throw new AuthError(`could not reach ${this.base} (${what}): ${transportError(e)}`);
    }
    const out = await jsonOf(resp);
    if (!resp.ok || typeof out?.error === "string") {
      const name = str(out, "error") ?? String(resp.status);
      const message = str(out, "message");
      throw new AuthError(`${what} was refused: ${name}${message ? `: ${message}` : ""}`);
    }
    return out;
  }

  async provision(pkceChallenge: string): Promise<Provision> {
    const out = await this.#post("provisioning a key", "/oauth/dpop-keys", {
      pkce_challenge: pkceChallenge,
    });
    const id = str(out, "provision_id");
    if (id === undefined) throw new AuthError("HappyView provisioned no key");
    return { provisionId: id, dpopKey: await P256Key.fromJwk(out?.dpop_key) };
  }

  async clientAssertion(issuer: string, provisionId: string, pkceVerifier: string) {
    const out = await this.#post("signing a client assertion", "/oauth/client-assertion", {
      issuer,
      provision_id: provisionId,
      pkce_verifier: pkceVerifier,
    });
    const a = str(out, "client_assertion");
    if (a === undefined) throw new AuthError("HappyView signed no client assertion");
    return a;
  }

  /** Answers how the ticket key pin went: `pinned`, or why not. */
  async registerSession(r: SessionRegistration): Promise<string | undefined> {
    const out = await this.#post("registering the session", "/oauth/sessions", {
      provision_id: r.provisionId,
      pkce_verifier: r.pkceVerifier,
      did: r.did,
      access_token: r.accessToken,
      ...(r.refreshToken !== null ? { refresh_token: r.refreshToken } : {}),
      expires_at: r.expiresAt,
      scopes: r.scopes,
      pds_url: r.pdsUrl,
      issuer: r.issuer,
      ticket_key_proof: r.ticketKeyProof,
    });
    return str(out, "ticket_pin");
  }

  /** A key proof by `key` for `lxm`, bound to the session's DPoP key. */
  keyProof(key: P256Key, lxm: string, dpopKey: P256Key, now = Date.now()): Promise<string> {
    return key.sign(KEY_PROOF_TYP, {
      aud: this.base,
      lxm,
      dpop_jkt: dpopKey.thumbprint(),
      iat: Math.floor(now / 1000),
      jti: crypto.randomUUID(),
    });
  }
}
