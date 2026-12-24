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

/** Waits on a loopback port for the browser to come back from signing in. */
async function loopback(): Promise<{
  port: number;
  params: Promise<URLSearchParams>;
  close: () => void;
}> {
  let settle!: (p: URLSearchParams) => void;
  const params = new Promise<URLSearchParams>((res) => {
    settle = res;
  });
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (url.pathname !== CALLBACK_PATH) {
      res.writeHead(404, { "Content-Length": "0", Connection: "close" }).end();
      return;
    }
    const failed = url.searchParams.has("error");
    const html = PAGE(
      failed ? "Sign-in wasn't completed." : "You're signed in to the HappyProto MCP server.",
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
    res.end(html, () => {
      server.close();
      settle(url.searchParams);
    });
  });
  await new Promise<void>((res, rej) => {
    server.once("error", rej);
    server.listen(0, "127.0.0.1", () => res());
  });
  const { port } = server.address() as AddressInfo;
  return { port, params, close: () => server.close() };
}

export async function login(client: HappyProtoClient, opts: LoginOptions): Promise<SignedIn> {
  const back = await loopback();
  let timer: NodeJS.Timeout | undefined;
  try {
    const nonce = randomBytes(16).toString("hex");
    const [redirectUri, state] =
      opts.redirect.kind === "loopback"
        ? [`http://127.0.0.1:${back.port}${CALLBACK_PATH}`, nonce]
        : [opts.redirect.url, `${back.port}.${nonce}`];
    const url = await client.authorize(opts.handle.trim().replace(/^@+/, ""), {
      redirect_uri: redirectUri,
      state,
    });
    opts.showUrl(url.href);
    if (opts.openBrowser) openBrowser(url.href);
    const timeout = new Promise<never>((_, rej) => {
      timer = setTimeout(
        () => rej(new Error("Timed out after 5 minutes waiting for you to sign in.")),
        TIMEOUT_MS,
      );
    });
    const params = await Promise.race([back.params, timeout]);
    if (params.has("error"))
      throw new Error(
        `Sign-in wasn't completed: ${params.get("error_description") ?? params.get("error")}`,
      );
    if (params.get("state") !== state)
      throw new Error("The sign-in response didn't match this sign-in. Try again.");
    const issuer = await client.pendingIssuer(state);
    const iss = params.get("iss");
    if (!issuer || !iss || iss.replace(/\/+$/, "") !== issuer.replace(/\/+$/, ""))
      throw new Error(
        `The sign-in response came from ${iss ?? "an unnamed server"}, not ${issuer ?? "the server asked"}.`,
      );
    const { session } = await client.callback(params, { redirect_uri: redirectUri });
    return await client.keep(session);
  } finally {
    clearTimeout(timer);
    back.close();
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
