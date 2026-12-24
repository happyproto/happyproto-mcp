import { homedir } from "node:os";
import { parseArgs } from "node:util";
import { fileAudit, type Tier } from "@happyview/mcp";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { HappyProtoApi } from "./api.ts";
import { HappyProtoClient, type SignedIn } from "./auth/client.ts";
import { login } from "./auth/login.ts";
import { createHappyProtoServer } from "./server.ts";
import { clientOf, type Settings, settingsFrom } from "./settings.ts";
import { SessionStorage, storeFor } from "./store.ts";
import { VERSION } from "./version.ts";

const HELP = `happyproto-mcp ${VERSION}: an MCP server for your HappyProto account, over stdio.

Usage:
  happyproto-mcp login <handle>   Sign in, in your browser.
  happyproto-mcp logout           Forget the stored session.
  happyproto-mcp status           Say who's signed in.
  happyproto-mcp [--allow-writes] [--allow-destructive] [--audit-log <path>]
                                  Run the server.

  --allow-writes        Offer tools that change things but can be undone.
  --allow-destructive   Also offer tools that can't be undone. Each asks the person first.
  --audit-log <path>    Append one JSON line per write or destructive call.
  --no-browser          With login: print the sign-in URL without opening it.

Without --allow-writes, the server only reads.
`;

function tiersFor(flags: { "allow-writes"?: boolean; "allow-destructive"?: boolean }): Set<Tier> {
  const tiers = new Set<Tier>(["read"]);
  if (flags["allow-writes"] || flags["allow-destructive"]) tiers.add("write");
  if (flags["allow-destructive"]) tiers.add("destructive");
  return tiers;
}

const say = (line: string) => process.stderr.write(`${line}\n`);

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      "allow-writes": { type: "boolean" },
      "allow-destructive": { type: "boolean" },
      "audit-log": { type: "string" },
      "no-browser": { type: "boolean" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean" },
    },
  });
  if (values.help) return void process.stdout.write(HELP);
  if (values.version) return void process.stdout.write(`${VERSION}\n`);

  const settings = settingsFrom(process.env, homedir());
  const storage = new SessionStorage(await storeFor(settings), settings.apiUrl);
  const [command, ...rest] = positionals;

  if (command === "logout") {
    await clientFor(settings, storage)
      .signedIn()
      .then((s) => s?.session.signOut())
      .catch(() => {});
    await storage.clear();
    return say(`Signed out of ${settings.apiUrl} on this machine.`);
  }

  const client = clientFor(settings, storage);
  if (command === "login") {
    const handle = rest[0];
    if (!handle) throw new Error("Usage: happyproto-mcp login <handle>");
    const signed = await login(client, {
      handle,
      redirect: settings.oauthRedirect,
      openBrowser: !values["no-browser"],
      showUrl: (url) => say(`Sign in at: ${url}`),
    });
    say(`Signed in as ${signed.session.did}. The session is kept in ${storage.where}.`);
    if (!signed.ticketKeyPinned)
      say(
        "HappyProto didn't pin this session's ticket key, so the project tools can't reach your projects' instances.",
      );
    return;
  }
  if (command === "status") {
    const signed = await client.signedIn().catch(() => null);
    return say(
      signed
        ? `Signed in to ${settings.apiUrl} as ${signed.session.did}${signed.ticketKeyPinned ? "" : " (no ticket key pinned)"}.`
        : `Not signed in to ${settings.apiUrl}.`,
    );
  }
  if (command !== undefined) throw new Error(`Unknown command ${command}. See --help.`);

  let signed: Promise<SignedIn> | undefined;
  const current = () => {
    signed ??= client.signedIn().then((s) => {
      if (!s)
        throw new Error(
          `Not signed in to ${settings.apiUrl}. Run \`happyproto-mcp login <handle>\`.`,
        );
      return s;
    });
    signed.catch(() => {
      signed = undefined;
    });
    return signed;
  };
  const api = new HappyProtoApi({
    url: settings.apiUrl,
    session: async () => (await current()).session,
  });
  const server = createHappyProtoServer({
    api,
    ticketKey: async () => {
      const s = await current();
      if (!s.ticketKeyPinned)
        throw new Error("This session has no ticket key pinned. Run `happyproto-mcp login` again.");
      return s.ticketKey;
    },
    tiers: tiersFor(values),
    ...(values["audit-log"] ? { audit: fileAudit(values["audit-log"]) } : {}),
  });
  await server.connect(new StdioServerTransport());
}

function clientFor(settings: Settings, storage: SessionStorage): HappyProtoClient {
  const { clientKey, clientId } = clientOf(settings);
  return new HappyProtoClient({
    instanceUrl: settings.apiUrl,
    clientKey,
    clientId,
    redirectUri: "http://127.0.0.1/oauth/callback",
    scopes: settings.oauthScope,
    storage,
  });
}

main().catch((cause: unknown) => {
  say(`happyproto-mcp: ${cause instanceof Error ? cause.message : String(cause)}`);
  process.exit(1);
});
