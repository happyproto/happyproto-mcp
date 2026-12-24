import { createHash, webcrypto } from "node:crypto";
import { inspect } from "node:util";

export const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

export const sha256b64url = (data: string | Uint8Array): string =>
  b64url(createHash("sha256").update(data).digest());

export interface PrivateJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  d: string;
}

export class KeyError extends Error {}

/** The ticket key HappyProto pins to a session: management tickets only ever bind to it. */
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
    if (typeof j.x !== "string" || typeof j.y !== "string" || typeof j.d !== "string") throw bad();
    const clean: PrivateJwk = { kty: "EC", crv: "P-256", x: j.x, y: j.y, d: j.d };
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

  /** RFC 7638. */
  thumbprint(): string {
    return sha256b64url(`{"crv":"P-256","kty":"EC","x":"${this.#jwk.x}","y":"${this.#jwk.y}"}`);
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

export const KEY_PROOF_TYP = "hv-key-proof+jwt";

/** A key proof by `key` for `lxm`, bound to the DPoP key with thumbprint `dpopJkt`. */
export const keyProof = (
  key: P256Key,
  aud: string,
  lxm: string,
  dpopJkt: string,
  now = Date.now(),
) =>
  key.sign(KEY_PROOF_TYP, {
    aud: aud.replace(/\/+$/, ""),
    lxm,
    dpop_jkt: dpopJkt,
    iat: Math.floor(now / 1000),
    jti: crypto.randomUUID(),
  });
