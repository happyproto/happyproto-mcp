// From hpy (src/atproto/dpop.ts): P-256 keys, DPoP proofs, and compact JWS.
import { createHash, randomBytes, webcrypto } from "node:crypto";
import { inspect } from "node:util";

export function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

export function randomToken(bytes: number): string {
  return b64url(randomBytes(bytes));
}

export function htu(url: string): string {
  const end = url.search(/[?#]/);
  return end === -1 ? url : url.slice(0, end);
}

export function sha256b64url(data: string | Uint8Array): string {
  return b64url(createHash("sha256").update(data).digest());
}

export interface PrivateJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  d: string;
}

export class KeyError extends Error {}

/** A P-256 signing key: a DPoP key, or the ticket key HappyProto pins to a session. */
export class P256Key {
  readonly #jwk: PrivateJwk;
  readonly #key: webcrypto.CryptoKey;

  private constructor(jwk: PrivateJwk, key: webcrypto.CryptoKey) {
    this.#jwk = jwk;
    this.#key = key;
  }

  static async generate(): Promise<P256Key> {
    const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
    ]);
    const j = await webcrypto.subtle.exportKey("jwk", pair.privateKey);
    return P256Key.fromJwk({ kty: "EC", crv: "P-256", x: j.x, y: j.y, d: j.d });
  }

  static async fromJwk(jwk: unknown): Promise<P256Key> {
    const bad = () => new KeyError("the key is not a P-256 private JWK");
    if (!jwk || typeof jwk !== "object") throw bad();
    const j = jwk as Record<string, unknown>;
    if (j.kty !== "EC" || j.crv !== "P-256") throw bad();
    for (const k of ["x", "y", "d"]) if (typeof j[k] !== "string") throw bad();
    const clean: PrivateJwk = {
      kty: "EC",
      crv: "P-256",
      x: j.x as string,
      y: j.y as string,
      d: j.d as string,
    };
    try {
      const key = await webcrypto.subtle.importKey(
        "jwk",
        { ...clean, ext: true },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"],
      );
      return new P256Key(clean, key);
    } catch {
      throw bad();
    }
  }

  toJwk(): PrivateJwk {
    return { ...this.#jwk };
  }

  publicJwk(): { kty: "EC"; crv: "P-256"; x: string; y: string } {
    return { kty: "EC", crv: "P-256", x: this.#jwk.x, y: this.#jwk.y };
  }

  thumbprint(): string {
    return sha256b64url(`{"crv":"P-256","kty":"EC","x":"${this.#jwk.x}","y":"${this.#jwk.y}"}`);
  }

  /** A DPoP proof for one request; `accessToken` adds `ath`, `nonce` the server's last `DPoP-Nonce`. */
  async proof(method: string, url: string, accessToken?: string | null, nonce?: string | null) {
    const claims: Record<string, unknown> = {
      jti: randomToken(16),
      htm: method.toUpperCase(),
      htu: htu(url),
      iat: Math.floor(Date.now() / 1000),
    };
    if (accessToken !== undefined && accessToken !== null) claims.ath = sha256b64url(accessToken);
    if (nonce !== undefined && nonce !== null) claims.nonce = nonce;
    return this.sign("dpop+jwt", claims);
  }

  /** A compact ES256 JWS whose header names `typ` and carries the public JWK. */
  async sign(typ: string, claims: Record<string, unknown>): Promise<string> {
    const header = { alg: "ES256", typ, jwk: this.publicJwk() };
    const input = `${b64url(Buffer.from(JSON.stringify(header)))}.${b64url(Buffer.from(JSON.stringify(claims)))}`;
    const sig = await webcrypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      this.#key,
      Buffer.from(input),
    );
    return `${input}.${b64url(new Uint8Array(sig))}`;
  }

  toString(): string {
    return `P256Key(${this.thumbprint()})`;
  }

  [inspect.custom](): string {
    return this.toString();
  }

  toJSON(): string {
    return this.toString();
  }
}

export interface Pkce {
  verifier: string;
  challenge: string;
}

export function newPkce(): Pkce {
  const verifier = randomToken(32);
  return { verifier, challenge: sha256b64url(verifier) };
}
