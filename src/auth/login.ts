// From hpy (src/atproto/login.ts): provision a DPoP key from HappyView, sign in
// to the user's PDS with it, and hand the session to HappyView, pinning a
// fresh ticket key to it so HappyProto issues management tickets bound to it.
import { spawn } from "node:child_process";
import type { Settings } from "../settings.ts";
import { clientOf } from "../settings.ts";
import type { Session } from "../store.ts";
import { AuthError } from "./errors.ts";
import { HappyViewAuth, SESSION_PIN_LXM } from "./happyview.ts";
import { newPkce, P256Key, randomToken } from "./keys.ts";
import * as oauth from "./oauth.ts";
import type { Resolver } from "./resolve.ts";

const CALLBACK_TIMEOUT_MS = 300_000;

export interface LoginOptions {
  identifier: string;
  openBrowser: boolean;
  showUrl: (url: string) => void;
}

export function rfc3339Secs(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export async function login(
  settings: Settings,
  resolver: Resolver,
  opts: LoginOptions,
  hv: HappyViewAuth = new HappyViewAuth(settings.apiUrl, clientOf(settings).clientKey),
): Promise<Session> {
  const { clientId } = clientOf(settings);
  const resolved = await resolver.resolve(opts.identifier);

  const hvPkce = newPkce();
  const provision = await hv.provision(hvPkce.challenge);
  const key = provision.dpopKey;

  const auth = resolved.auth;
  const listener = await oauth.listen();
  try {
    const pdsPkce = newPkce();
    const [redirectUri, state] =
      settings.oauthRedirect.kind === "loopback"
        ? [`http://127.0.0.1:${listener.port}/oauth/callback`, randomToken(16)]
        : [settings.oauthRedirect.url, `${listener.port}.${randomToken(16)}`];
    const assertion = async () =>
      settings.oauthClientAuth === "assertion"
        ? hv.clientAssertion(auth.issuer, provision.provisionId, hvPkce.verifier)
        : null;

    const { requestUri, nonce } = await oauth.par(
      auth,
      {
        clientId,
        redirectUri,
        scope: settings.oauthScope,
        state,
        codeChallenge: pdsPkce.challenge,
        loginHint: opts.identifier.trim().replace(/^@+/, ""),
        clientAssertion: await assertion(),
      },
      key,
    );

    const url = oauth.authorizeUrl(auth, clientId, requestUri);
    opts.showUrl(url);
    if (opts.openBrowser) openBrowser(url);
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, rej) => {
      timer = setTimeout(
        () => rej(new AuthError("timed out after 5 minutes waiting for you to sign in")),
        CALLBACK_TIMEOUT_MS,
      );
    });
    const callback = await Promise.race([listener.callback, timeout]).finally(() =>
      clearTimeout(timer),
    );
    if (callback.state !== state)
      throw new AuthError("the sign-in response's state did not match this request; try again");
    if (callback.iss === null)
      throw new AuthError(
        "the sign-in response did not say which server sent it (no `iss`); try again",
      );
    if (callback.iss.replace(/\/+$/, "") !== auth.issuer.replace(/\/+$/, ""))
      throw new AuthError(`the sign-in response came from ${callback.iss}, not ${auth.issuer}`);

    const tokens = await oauth.exchange(
      auth,
      {
        clientId,
        redirectUri,
        code: callback.code,
        codeVerifier: pdsPkce.verifier,
        clientAssertion: await assertion(),
      },
      key,
      nonce,
    );
    if (tokens.sub !== resolved.did)
      throw new AuthError(
        `the PDS issued a token for ${tokens.sub} instead of ${resolved.did}; nothing was saved`,
      );
    if (!tokens.scope.split(" ").includes("atproto"))
      throw new AuthError(`the PDS granted \`${tokens.scope}\`, which lacks \`atproto\``);

    const ticketKey = await P256Key.generate();
    const pin = await hv.registerSession({
      provisionId: provision.provisionId,
      pkceVerifier: hvPkce.verifier,
      did: resolved.did,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresAt: rfc3339Secs(new Date(Date.now() + (tokens.expiresIn ?? 3600) * 1000)),
      scopes: tokens.scope,
      pdsUrl: resolved.pds,
      issuer: auth.issuer,
      ticketKeyProof: await hv.keyProof(ticketKey, SESSION_PIN_LXM, key),
    });

    return {
      apiUrl: hv.base,
      did: resolved.did,
      handle: resolved.handle,
      scopes: tokens.scope,
      accessToken: tokens.accessToken,
      dpopKey: key,
      ticketKey,
      ticketKeyPinned: pin === "pinned",
    };
  } finally {
    listener.close();
  }
}

export function openBrowser(url: string): void {
  const [cmd, args] =
    process.platform === "darwin"
      ? ["open", [url]]
      : process.platform === "win32"
        ? ["cmd", ["/C", "start", "", url]]
        : ["xdg-open", [url]];
  try {
    const child = spawn(cmd as string, args as string[], { stdio: "ignore", detached: true });
    child.on("error", () => {});
    child.unref();
  } catch {}
}
