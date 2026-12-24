import { createHash, webcrypto } from "node:crypto";
import { Limiter } from "@happyview/mcp";
import { HappyViewSession, importJwk } from "@happyview/oauth-client";
import { HappyProtoApi } from "../src/api.ts";
import { P256Key } from "../src/auth/keys.ts";

export const API = "https://api.example.test";
export const INSTANCE = "https://my-appview.example.test";

export const PROJECT = {
  id: "0b6c3c1e-8f00-4a59-9a43-2d8f6f0d2a11",
  slug: "my-appview",
  url: INSTANCE,
  plan: "starter",
  state: "running",
  version: "3.0.0",
  role: "owner",
};

export const b64 = (data: string | Uint8Array) =>
  createHash("sha256").update(data).digest("base64url");

export interface Jws {
  header: Record<string, unknown> & { jwk: JsonWebKey };
  claims: Record<string, unknown>;
}

/** Decodes a compact ES256 JWS and checks its signature against the JWK in its header. */
export async function verified(jws: string): Promise<Jws> {
  const [h, c, s] = jws.split(".");
  const header = JSON.parse(Buffer.from(h!, "base64url").toString()) as Jws["header"];
  const claims = JSON.parse(Buffer.from(c!, "base64url").toString()) as Record<string, unknown>;
  const key = await webcrypto.subtle.importKey(
    "jwk",
    header.jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const ok = await webcrypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    Buffer.from(s!, "base64url"),
    Buffer.from(`${h}.${c}`),
  );
  if (!ok) throw new Error("bad signature");
  return { header, claims };
}

export interface Seen {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: string | undefined;
}

export type Answer = { status?: number; body?: unknown; headers?: Record<string, string> };
export type Route = Answer | ((seen: Seen) => Answer | Promise<Answer>);

/** HappyProto's API and one managed instance, answering from a table of "METHOD url-path" routes. */
export async function fakeHappyProto(routes: Record<string, Route>) {
  const seen: Seen[] = [];
  const dpopKey = await P256Key.generate();
  const ticketKey = await P256Key.generate();
  const fetchFn = (async (input: URL | RequestInfo, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers = Object.fromEntries(new Headers(init?.headers as HeadersInit | undefined));
    const raw = init?.body;
    const body =
      raw === undefined || raw === null
        ? undefined
        : typeof raw === "string"
          ? raw
          : Buffer.from(raw as Uint8Array).toString();
    const s: Seen = { method: init?.method ?? "GET", url, headers, body };
    seen.push(s);
    const key = `${s.method} ${url.origin === INSTANCE ? "instance " : ""}${url.pathname}`;
    const route = routes[key];
    if (!route)
      return new Response(JSON.stringify({ error: "NotFound", message: `no route ${key}` }), {
        status: 404,
      });
    const a = typeof route === "function" ? await route(s) : route;
    return new Response(a.body === undefined ? "" : JSON.stringify(a.body), {
      status: a.status ?? 200,
      headers: a.headers ?? {},
    });
  }) as typeof fetch;
  const session = new HappyViewSession({
    did: "did:plc:fixtureuser000000000000",
    dpopKey: await importJwk(dpopKey.toJwk() as JsonWebKey),
    accessToken: "access-token",
    clientKey: "hvc_test",
    instanceUrl: API,
    fetch: fetchFn,
  });
  const api = new HappyProtoApi({
    url: API,
    session: async () => session,
    sleep: async () => {},
    limiter: new Limiter(4),
  });
  return { api, seen, dpopKey, ticketKey, fetch: fetchFn };
}

/** A ticket shaped like HappyProto's, good for `life` seconds from `iat`. */
export function ticketFor(iat: number, life = 60, jti = "t1") {
  const part = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${part({ alg: "ES256", typ: "hv-ticket+jwt" })}.${part({ iat, exp: iat + life, jti })}.sig`;
}
