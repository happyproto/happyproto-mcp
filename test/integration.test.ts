import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { Limiter } from "@happyview/mcp";
import { HappyViewSession, importJwk } from "@happyview/oauth-client";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { beforeAll, describe, expect, it } from "vitest";
import { HappyProtoApi } from "../src/api.ts";
import { P256Key } from "../src/auth/keys.ts";
import { createHappyProtoServer } from "../src/server.ts";
import { TICKET_METHOD } from "../src/tickets.ts";
import { verified } from "./fake.ts";

// A fake HappyProto issuing real tickets to a local HappyView that trusts it
// (test/stack/tickets.yml). Runs only when that instance is up.
const url = process.env.HPMCP_URL;
const issuerPath = process.env.HPMCP_ISSUER;
const live = describe.skipIf(!url || !issuerPath);

const API = "https://api.example.test";
const SUPER = "did:plc:fixturesuper000000000000";
const PROJECT_ID = "0b6c3c1e-8f00-4a59-9a43-2d8f6f0d2a11";
const NSID = "test.hpmcp.ticketed";

const b64 = (b: string | Uint8Array) => Buffer.from(b).toString("base64url");

async function issuer() {
  const { kid, ...jwk } = JSON.parse(readFileSync(issuerPath!, "utf8")) as JsonWebKey & {
    kid: string;
  };
  const key = await webcrypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  return async (claims: Record<string, unknown>) => {
    const input = `${b64(JSON.stringify({ alg: "ES256", typ: "hv-ticket+jwt", kid }))}.${b64(JSON.stringify(claims))}`;
    const sig = await webcrypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      Buffer.from(input),
    );
    return `${input}.${b64(new Uint8Array(sig))}`;
  };
}

live("against a local HappyView that trusts a test issuer", { timeout: 60_000 }, () => {
  let connect: (role?: "admin" | "deployer" | "member") => Promise<Client>;
  const issued: Record<string, unknown>[] = [];

  beforeAll(async () => {
    const sign = await issuer();
    const dpopKey = await P256Key.generate();
    const ticketKey = await P256Key.generate();
    connect = async (role) => {
      const fakeApi = (async (input: URL | RequestInfo, init?: RequestInit) => {
        const u = new URL(String(input));
        if (u.pathname === "/xrpc/at.happyproto.server.listInstances") {
          return Response.json({
            instances: [{ id: PROJECT_ID, slug: "local", url, plan: "test", state: "running" }],
          });
        }
        if (u.pathname === `/xrpc/${TICKET_METHOD}`) {
          const { keyProof, maxRole } = JSON.parse(String(init?.body)) as {
            keyProof: string;
            maxRole: "admin" | "deployer" | "member";
          };
          const ranks = ["member", "deployer", "admin"];
          const granted = ranks[Math.min(ranks.indexOf(maxRole), ranks.indexOf(role ?? "admin"))]!;
          const proof = await verified(keyProof);
          expect(proof.claims).toMatchObject({
            aud: API,
            lxm: TICKET_METHOD,
            dpop_jkt: dpopKey.thumbprint(),
          });
          const { x, y } = proof.header.jwk;
          const jkt = createHash("sha256")
            .update(`{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`)
            .digest("base64url");
          const iat = Math.floor(Date.now() / 1000);
          const claims = {
            iss: API,
            sub: SUPER,
            aud: `hpy:instance:${PROJECT_ID}`,
            cnf: { jkt },
            iat,
            exp: iat + 60,
            jti: crypto.randomUUID(),
            v: 2,
            role: granted,
          };
          issued.push(claims);
          return Response.json({
            ticket: await sign(claims),
            expiresAt: iat + 60,
            audience: claims.aud,
            url,
            role: granted,
          });
        }
        return Response.json({ error: "NotFound" }, { status: 404 });
      }) as typeof fetch;
      const session = new HappyViewSession({
        did: "did:plc:fixtureuser000000000000",
        dpopKey: await importJwk(dpopKey.toJwk() as JsonWebKey),
        accessToken: "access-token",
        clientKey: "hvc_test",
        instanceUrl: API,
        fetch: fakeApi,
      });
      const api = new HappyProtoApi({
        url: API,
        session: async () => session,
        limiter: new Limiter(4),
      });
      const server = createHappyProtoServer({
        api,
        ticketKey: async () => ticketKey,
        tiers: new Set(["read", "write", "destructive"]),
        confirmInChat: true,
      });
      const client = new Client({ name: "integration", version: "0" });
      const [a, b] = InMemoryTransport.createLinkedPair();
      await Promise.all([server.connect(a), client.connect(b)]);
      return client;
    };
  });

  const text = (r: unknown) => (r as { content: { text: string }[] }).content[0]!.text;
  const failed = (r: unknown) => (r as { isError?: boolean }).isError === true;
  const out = (r: unknown) =>
    (r as { structuredContent: { status: string; confirm?: string } }).structuredContent;

  it("reads the instance with a member ticket", async () => {
    const client = await connect();
    const r = await client.callTool({ name: "instance_overview", arguments: { project: "local" } });
    expect(failed(r), text(r)).toBe(false);
    expect(issued.map((c) => c.role)).toEqual(["member"]);
  });

  it("runs every read tool, with a member ticket where that's enough", async () => {
    const client = await connect();
    const from = issued.length;
    const outcomes: Record<string, string> = {};
    for (const name of [
      "lexicons_list",
      "network_lexicons_list",
      "scripts_list",
      "script_languages",
      "script_variables_list",
      "plugins_list",
      "plugins_available",
      "jobs_list",
      "dead_letters_list",
      "events_list",
      "labelers_list",
      "settings_list",
      "instance_project_get",
    ]) {
      const r = await client.callTool({ name, arguments: { project: "local" } });
      outcomes[name] = failed(r) ? text(r).split("\n")[0]! : "ok";
    }
    expect(
      Object.values(outcomes).every((o) => o === "ok"),
      JSON.stringify(outcomes),
    ).toBe(true);
    expect(issued.slice(from).map((c) => c.role)).toEqual(["member", "admin"]);
  });

  it("writes and deletes with ticket proofs over request bodies", async () => {
    const client = await connect();
    const lexicon = {
      lexicon: 1,
      id: NSID,
      defs: { main: { type: "record", key: "tid", record: { type: "object", properties: {} } } },
    };
    const put = await client.callTool({
      name: "lexicon_put",
      arguments: { project: "local", lexicon },
    });
    expect(failed(put), text(put)).toBe(false);
    const ask = await client.callTool({
      name: "lexicon_delete",
      arguments: { project: "local", id: NSID },
    });
    expect(out(ask).status).toBe("confirmation_required");
    const done = await client.callTool({
      name: "lexicon_delete",
      arguments: { project: "local", id: NSID, confirm: out(ask).confirm },
    });
    expect(failed(done), text(done)).toBe(false);
    expect(issued.slice(-2).map((c) => c.role)).toEqual(["deployer", "admin"]);
  });

  it("holds a member's ticket to a member's permissions", async () => {
    const client = await connect("member");
    const read = await client.callTool({ name: "lexicons_list", arguments: { project: "local" } });
    expect(failed(read), text(read)).toBe(false);
    const write = await client.callTool({
      name: "lexicon_put",
      arguments: { project: "local", lexicon: { lexicon: 1, id: NSID, defs: {} } },
    });
    expect(failed(write)).toBe(true);
    expect(text(write)).toMatch(/^Forbidden/);
  });
});
