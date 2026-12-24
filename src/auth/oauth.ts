// From hpy (src/atproto/oauth.ts): PAR, the loopback callback, and the token
// exchange with a PDS's authorization server, each with a DPoP proof made by
// the key HappyView provisioned.
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { AuthError } from "./errors.ts";
import { jsonOf, request, str, transportError } from "./http.ts";
import type { P256Key } from "./keys.ts";
import type { AuthServer } from "./resolve.ts";

const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

export interface ParParams {
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string;
  codeChallenge: string;
  loginHint?: string | null;
  /** HappyView-signed, for a confidential client; null for a public one. */
  clientAssertion: string | null;
}

export interface TokenParams {
  clientId: string;
  redirectUri: string;
  code: string;
  codeVerifier: string;
  clientAssertion: string | null;
}

export interface TokenSet {
  accessToken: string;
  refreshToken: string | null;
  expiresIn: number | null;
  scope: string;
  sub: string;
}

export interface Callback {
  code: string;
  state: string;
  iss: string | null;
}

/** A form POST with a DPoP proof, retried once when the server asks for a nonce. */
async function postForm(
  what: string,
  url: string,
  form: [string, string][],
  key: P256Key,
  startNonce: string | null,
): Promise<{ body: Record<string, unknown> | undefined; nonce: string | null }> {
  let nonce = startNonce;
  for (let attempt = 0; attempt < 2; attempt++) {
    const proof = await key.proof("POST", url, null, nonce);
    let resp: Response;
    try {
      resp = await request(url, {
        method: "POST",
        headers: { dpop: proof, "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(form).toString(),
      });
    } catch (e) {
      throw new AuthError(
        `could not reach the authorization server (${what}): ${transportError(e)}`,
      );
    }
    const newNonce = resp.headers.get("dpop-nonce");
    const body = await jsonOf(resp);
    if (resp.ok) return { body, nonce: newNonce ?? nonce };
    if (str(body, "error") === "use_dpop_nonce" && attempt === 0 && newNonce !== null) {
      nonce = newNonce;
      continue;
    }
    const error = str(body, "error") ?? "unknown_error";
    const d = str(body, "error_description");
    throw new AuthError(`${what} was refused (${resp.status}): ${error}${d ? `: ${d}` : ""}`);
  }
  throw new Error("unreachable: the loop returns on its second attempt");
}

export async function par(auth: AuthServer, p: ParParams, key: P256Key) {
  const form: [string, string][] = [
    ["response_type", "code"],
    ["client_id", p.clientId],
    ["redirect_uri", p.redirectUri],
    ["scope", p.scope],
    ["state", p.state],
    ["code_challenge", p.codeChallenge],
    ["code_challenge_method", "S256"],
  ];
  if (p.clientAssertion !== null) {
    form.push(["client_assertion_type", ASSERTION_TYPE]);
    form.push(["client_assertion", p.clientAssertion]);
  }
  if (p.loginHint) form.push(["login_hint", p.loginHint]);
  const { body, nonce } = await postForm("the sign-in request", auth.parEndpoint, form, key, null);
  const requestUri = str(body, "request_uri");
  if (requestUri === undefined)
    throw new AuthError("the authorization server answered no request_uri");
  return { requestUri, nonce };
}

export function authorizeUrl(auth: AuthServer, clientId: string, requestUri: string): string {
  return `${auth.authorizationEndpoint}?${new URLSearchParams([
    ["client_id", clientId],
    ["request_uri", requestUri],
  ])}`;
}

export async function exchange(
  auth: AuthServer,
  p: TokenParams,
  key: P256Key,
  nonce: string | null,
): Promise<TokenSet> {
  const form: [string, string][] = [
    ["grant_type", "authorization_code"],
    ["code", p.code],
    ["redirect_uri", p.redirectUri],
    ["code_verifier", p.codeVerifier],
    ["client_id", p.clientId],
  ];
  if (p.clientAssertion !== null) {
    form.push(["client_assertion_type", ASSERTION_TYPE]);
    form.push(["client_assertion", p.clientAssertion]);
  }
  const { body } = await postForm("the token request", auth.tokenEndpoint, form, key, nonce);
  const field = (name: string) => {
    const v = str(body, name);
    if (v === undefined) throw new AuthError(`the token response has no ${name}`);
    return v;
  };
  const expires = body?.expires_in;
  return {
    accessToken: field("access_token"),
    refreshToken: str(body, "refresh_token") ?? null,
    expiresIn:
      typeof expires === "number" && Number.isInteger(expires) && expires >= 0 ? expires : null,
    scope: field("scope"),
    sub: field("sub"),
  };
}

export function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export type CallbackOutcome = { kind: "signed-in" } | { kind: "failed"; message: string };

const STYLE =
  ":root{color-scheme:light dark}body{display:grid;place-items:center;min-height:100vh;margin:0;font:16px/1.5 ui-sans-serif,system-ui,sans-serif}main{max-width:26rem;padding:2rem;text-align:center}h1{font-size:1.5rem;font-weight:500}";

export function callbackPage(outcome: CallbackOutcome): string {
  const heading =
    outcome.kind === "signed-in"
      ? "You're signed in to the HappyProto MCP server."
      : escapeHtml(outcome.message);
  return `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>HappyProto MCP</title><style>${STYLE}</style><body><main><h1>${heading}</h1><p>You can close this tab and return to your terminal.</p></main></body></html>`;
}

/** Binds the loopback redirect listener; `callback` settles when the browser comes back. */
export async function listen(): Promise<{
  port: number;
  callback: Promise<Callback>;
  close: () => void;
}> {
  let settle!: (r: { ok: Callback } | { err: AuthError }) => void;
  const done = new Promise<{ ok: Callback } | { err: AuthError }>((res) => {
    settle = res;
  });
  const server = createServer((req, res) => {
    const target = new URL(req.url ?? "/", "http://127.0.0.1");
    if (target.pathname !== "/oauth/callback") {
      res.writeHead(404, { "Content-Length": "0", Connection: "close" }).end();
      return;
    }
    const params = target.searchParams;
    const error = params.get("error");
    const code = params.get("code");
    const state = params.get("state");
    let result: { ok: Callback } | { err: AuthError };
    let outcome: CallbackOutcome;
    if (error !== null) {
      const why = params.get("error_description") ?? error;
      result = { err: new AuthError(`sign-in was not completed: ${why}`) };
      outcome = { kind: "failed", message: `Sign-in was not completed: ${why}.` };
    } else if (code !== null && state !== null) {
      result = { ok: { code, state, iss: params.get("iss") } };
      outcome = { kind: "signed-in" };
    } else {
      result = { err: new AuthError("the sign-in response had no code") };
      outcome = { kind: "failed", message: "Sign-in failed: the response had no code." };
    }
    const html = callbackPage(outcome);
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Length": String(Buffer.byteLength(html)),
      Connection: "close",
    });
    res.end(html, () => {
      server.close();
      settle(result);
    });
  });
  await new Promise<void>((res, rej) => {
    server.once("error", rej);
    server.listen(0, "127.0.0.1", () => res());
  });
  const port = (server.address() as AddressInfo).port;
  const callback = done.then((r) => {
    if ("err" in r) throw r.err;
    return r.ok;
  });
  callback.catch(() => {});
  return { port, callback, close: () => server.close() };
}
