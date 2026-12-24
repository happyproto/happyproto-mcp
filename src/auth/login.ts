import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import type { Redirect } from "../settings.ts";
import type { HappyProtoClient, SignedIn } from "./client.ts";

const CALLBACK_PATH = "/oauth/callback";
const TIMEOUT_MS = 300_000;

export interface LoginOptions {
  handle: string;
  /** loopback: straight back to this machine. relay: a hosted page that forwards to the port in `state`. */
  redirect: Redirect;
  openBrowser: boolean;
  showUrl: (url: string) => void;
}

const PAGE = (heading: string) =>
  `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>HappyProto MCP</title><style>:root{color-scheme:light dark}body{display:grid;place-items:center;min-height:100vh;margin:0;font:16px/1.5 system-ui,sans-serif}main{max-width:26rem;padding:2rem;text-align:center}</style><body><main><h1>${heading}</h1><p>You can close this tab and return to your terminal.</p></main></body></html>`;

interface Callback {
  params: URLSearchParams;
  /** Ends the browser's request with a page saying how the sign-in went. */
  answer: (signedIn: boolean) => void;
}

/**
 * Waits on a loopback port for the browser to come back from signing in.
 * Requests that don't carry this sign-in's state are turned away, and the
 * one that does is answered only once the sign-in has finished.
 */
async function loopback(state: () => string | undefined): Promise<{
  port: number;
  callback: Promise<Callback>;
  close: () => void;
}> {
  let settle!: (c: Callback) => void;
  const callback = new Promise<Callback>((res) => {
    settle = res;
  });
  let taken = false;
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const expected = state();
    if (
      taken ||
      url.pathname !== CALLBACK_PATH ||
      !expected ||
      url.searchParams.get("state") !== expected
    ) {
      res.writeHead(404, { "Content-Length": "0", Connection: "close" }).end();
      return;
    }
    taken = true;
    settle({
      params: url.searchParams,
      answer: (signedIn) => {
        const html = PAGE(
          signedIn ? "You're signed in to the HappyProto MCP server." : "Sign-in wasn't completed.",
        );
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
          "Content-Length": String(Buffer.byteLength(html)),
          Connection: "close",
        });
        res.end(html);
      },
    });
  });
  await new Promise<void>((res, rej) => {
    server.once("error", rej);
    server.listen(0, "127.0.0.1", () => res());
  });
  const { port } = server.address() as AddressInfo;
  return {
    port,
    callback,
    close: () => {
      server.close();
      server.closeAllConnections();
    },
  };
}

export async function login(client: HappyProtoClient, opts: LoginOptions): Promise<SignedIn> {
  let state: string | undefined;
  const back = await loopback(() => state);
  let timer: NodeJS.Timeout | undefined;
  let answer: ((signedIn: boolean) => void) | undefined;
  let signedIn = false;
  try {
    const nonce = randomBytes(16).toString("hex");
    const sent = opts.redirect.kind === "loopback" ? nonce : `${back.port}.${nonce}`;
    const redirectUri =
      opts.redirect.kind === "loopback"
        ? `http://127.0.0.1:${back.port}${CALLBACK_PATH}`
        : opts.redirect.url;
    state = sent;
    const url = await client.authorize(opts.handle.trim().replace(/^@+/, ""), {
      redirect_uri: redirectUri,
      state: sent,
    });
    opts.showUrl(url.href);
    if (opts.openBrowser) openBrowser(url.href);
    const timeout = new Promise<never>((_, rej) => {
      timer = setTimeout(
        () => rej(new Error("Timed out after 5 minutes waiting for you to sign in.")),
        TIMEOUT_MS,
      );
    });
    const came = await Promise.race([back.callback, timeout]);
    answer = came.answer;
    const { params } = came;
    if (params.has("error"))
      throw new Error(
        `Sign-in wasn't completed: ${params.get("error_description") ?? params.get("error")}`,
      );
    const issuer = await client.pendingIssuer(sent);
    const iss = params.get("iss");
    if (!issuer || !iss || iss.replace(/\/+$/, "") !== issuer.replace(/\/+$/, ""))
      throw new Error(
        `The sign-in response came from ${iss ?? "an unnamed server"}, not ${issuer ?? "the server asked"}.`,
      );
    const { session } = await client.callback(params, { redirect_uri: redirectUri });
    const kept = await client.keep(session);
    signedIn = true;
    return kept;
  } finally {
    clearTimeout(timer);
    answer?.(signedIn);
    if (state) await client.forgetPending(state).catch(() => {});
    back.close();
  }
}

/** Only https pages, or a page on this machine, are opened. */
export function browserCommand(
  url: string,
  platform: NodeJS.Platform = process.platform,
): [string, string[]] {
  const parsed = new URL(url);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && local))
    throw new Error(`Won't open ${parsed.protocol} URLs in a browser.`);
  const href = parsed.href;
  if (platform === "darwin") return ["open", [href]];
  if (platform === "win32") return ["rundll32", ["url.dll,FileProtocolHandler", href]];
  return ["xdg-open", [href]];
}

export function openBrowser(url: string): void {
  try {
    const [cmd, args] = browserCommand(url);
    const child = spawn(cmd, args, { stdio: "ignore", detached: true });
    child.on("error", () => {});
    child.unref();
  } catch {}
}
