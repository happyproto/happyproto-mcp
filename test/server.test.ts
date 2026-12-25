import { HAPPYVIEW_TOOLS, type Tier } from "@happyview/mcp";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { createHappyProtoServer } from "../src/server.ts";
import { TICKET_METHOD } from "../src/tickets.ts";
import { HAPPYPROTO_TOOLS } from "../src/tools/index.ts";
import {
  API,
  b64,
  fakeHappyProto,
  INSTANCE,
  PROJECT,
  type Route,
  type Seen,
  ticketFor,
  verified,
} from "./fake.ts";

const LIST = { "GET /xrpc/at.happyproto.server.listInstances": { body: { instances: [PROJECT] } } };

async function connect(
  routes: Record<string, Route>,
  tiers: Tier[] = ["read"],
  confirmInChat = tiers.includes("destructive"),
) {
  const fake = await fakeHappyProto({ ...LIST, ...routes });
  const server = createHappyProtoServer({
    api: fake.api,
    ticketKey: async () => fake.ticketKey,
    tiers: new Set(tiers),
    fetch: fake.fetch,
    confirmInChat,
  });
  const client = new Client({ name: "test", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  return { client, ...fake };
}

const text = (r: unknown) => (r as { content: { text: string }[] }).content[0]?.text ?? "";
const out = (r: unknown) =>
  (
    r as {
      structuredContent: {
        status: string;
        data: Record<string, unknown>;
        confirm?: string;
        preview?: string;
      };
    }
  ).structuredContent;

describe("tool list", () => {
  it("offers account reads and every HappyView read, each taking a project", async () => {
    const { client } = await connect({});
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name);
    expect(names).toContain("projects_list");
    expect(names).toContain("lexicons_list");
    expect(names).not.toContain("project_stop");
    expect(names).not.toContain("lexicon_put");
    const lexicons = tools.find((t) => t.name === "lexicons_list")!;
    expect(lexicons.inputSchema.required).toContain("project");
  });

  it("offers everything, once, with every tier allowed", async () => {
    const { client } = await connect({}, ["read", "write", "destructive"]);
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(HAPPYPROTO_TOOLS.length + HAPPYVIEW_TOOLS.length);
    expect(new Set(tools.map((t) => t.name)).size).toBe(tools.length);
    expect(tools.find((t) => t.name === "project_delete")?.annotations?.destructiveHint).toBe(true);
  });
});

describe("account API", () => {
  it("calls as the signed-in person with a DPoP proof", async () => {
    const { client, seen, dpopKey } = await connect({});
    const r = await client.callTool({ name: "projects_list", arguments: {} });
    expect(r.isError).toBeFalsy();
    expect(text(r)).toContain("my-appview (https://my-appview.example.test, starter plan, running");
    const call = seen[0]!;
    expect(call.headers.authorization).toBe("DPoP access-token");
    expect(call.headers["x-client-key"]).toBe("hvc_test");
    const proof = await verified(call.headers.dpop!);
    expect(proof.header.typ).toBe("dpop+jwt");
    expect(proof.header.jwk).toMatchObject(dpopKey.publicJwk());
    expect(proof.claims).toMatchObject({
      htm: "GET",
      htu: `${API}/xrpc/at.happyproto.server.listInstances`,
      ath: b64("access-token"),
    });
  });

  it("answers the server's DPoP nonce", async () => {
    let n = 0;
    const { client, seen } = await connect({
      "GET /xrpc/at.happyproto.actor.getAccount": () =>
        n++ === 0
          ? { status: 401, body: { error: "use_dpop_nonce" }, headers: { "dpop-nonce": "n1" } }
          : { body: { isCustomer: true, instanceCount: 1 } },
    });
    const r = await client.callTool({ name: "account_get", arguments: {} });
    expect(text(r)).toMatch(/^A HappyProto customer, with 1 project\./);
    expect((await verified(seen[1]!.headers.dpop!)).claims.nonce).toBe("n1");
  });

  it("reads a project by slug", async () => {
    const { client, seen } = await connect({
      "GET /xrpc/at.happyproto.server.getInstance": { body: { instance: PROJECT } },
    });
    const r = await client.callTool({ name: "project_get", arguments: { project: "my-appview" } });
    expect(r.isError).toBeFalsy();
    expect(seen.at(-1)!.url.searchParams.get("id")).toBe(PROJECT.id);
  });

  it("says when a project isn't the person's", async () => {
    const { client } = await connect({});
    const r = await client.callTool({ name: "project_get", arguments: { project: "elsewhere" } });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/^NotFound: No project elsewhere among yours/);
  });

  it("reports a refusal that arrives as 200 OK", async () => {
    const { client } = await connect(
      {
        "POST /xrpc/at.happyproto.server.startInstance": {
          body: { error: "OperationInProgress", message: "Another change is running." },
        },
      },
      ["read", "write"],
    );
    const r = await client.callTool({
      name: "project_start",
      arguments: { project: "my-appview" },
    });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/^OperationInProgress: Another change is running\./);
  });

  it("asks the person to sign in again when the session is refused", async () => {
    const { client } = await connect({
      "GET /xrpc/at.happyproto.actor.getAccount": {
        status: 401,
        body: { error: "AuthRequired", message: "Session expired." },
      },
    });
    const r = await client.callTool({ name: "account_get", arguments: {} });
    expect(text(r)).toContain("run `happyproto-mcp login` again");
  });
});

const now = Math.floor(Date.now() / 1000);
const routes = (tickets: string[]) => ({
  [`POST /xrpc/${TICKET_METHOD}`]: (s: Seen) => ({
    body: {
      ticket: tickets.shift() ?? ticketFor(now, 60, "spare"),
      expiresAt: now + 60,
      audience: `hpy:instance:${PROJECT.id}`,
      url: INSTANCE,
      role: JSON.parse(s.body!).maxRole,
    },
  }),
});

describe("managed instances", () => {
  it("never puts a ticket, proof, or DPoP header in an error", async () => {
    const { client, seen } = await connect(
      {
        ...routes([ticketFor(now, 60, "a"), ticketFor(now, 60, "b")]),
        "GET instance /admin/lexicons": { status: 401, body: { error: "ticket_expired" } },
        "GET instance /admin/stats": { status: 500, body: { error: "Internal", message: "boom" } },
        "GET instance /admin/scripts": () => {
          throw new TypeError("fetch failed");
        },
        "GET /xrpc/at.happyproto.actor.getAccount": {
          status: 401,
          body: { error: "AuthRequired", message: "Session revoked." },
        },
      },
      ["read"],
    );
    const results = [
      await client.callTool({ name: "lexicons_list", arguments: { project: "my-appview" } }),
      await client.callTool({ name: "instance_overview", arguments: { project: "my-appview" } }),
      await client.callTool({ name: "scripts_list", arguments: { project: "my-appview" } }),
      await client.callTool({ name: "account_get", arguments: {} }),
    ];
    const secrets = seen.flatMap((s) =>
      ["authorization", "dpop", "hv-ticket-proof"]
        .map((h) => s.headers[h])
        .filter((v): v is string => !!v)
        .flatMap((v) => [v, v.replace(/^(DPoP|HV-Ticket) /, "")]),
    );
    expect(secrets.length).toBeGreaterThan(4);
    for (const r of results) {
      expect(r.isError).toBe(true);
      for (const secret of secrets) expect(JSON.stringify(r)).not.toContain(secret);
    }
  });

  it("follows the instance to the URL a new ticket names", async () => {
    const urls = [INSTANCE, "https://moved.example.test"];
    const { client, seen } = await connect({
      [`POST /xrpc/${TICKET_METHOD}`]: () => ({
        body: {
          ticket: ticketFor(now, 1, `t${urls.length}`),
          expiresAt: now + 1,
          audience: `hpy:instance:${PROJECT.id}`,
          url: urls.length > 1 ? urls.shift()! : urls[0]!,
          role: "member",
        },
      }),
      "GET instance /admin/lexicons": { body: { lexicons: [] } },
      "GET /admin/lexicons": { body: { lexicons: [] } },
    });
    const call = () =>
      client.callTool({ name: "lexicons_list", arguments: { project: "my-appview" } });
    const a = await call();
    expect(a.isError, text(a)).toBeFalsy();
    const b = await call();
    expect(b.isError, text(b)).toBeFalsy();
    const origins = seen
      .filter((s) => s.url.pathname === "/admin/lexicons")
      .map((s) => s.url.origin);
    expect(origins).toEqual([INSTANCE, "https://moved.example.test"]);
  });

  it("reaches a project's instance with a ticket and a proof per request", async () => {
    const ticket = ticketFor(now);
    const { client, seen, ticketKey, dpopKey } = await connect({
      ...routes([ticket]),
      "GET instance /admin/lexicons": { body: { lexicons: [{ id: "com.example.post" }] } },
    });
    const r = await client.callTool({
      name: "lexicons_list",
      arguments: { project: "my-appview", q: "post" },
    });
    expect(r.isError, text(r)).toBeFalsy();
    expect(out(r).data).toMatchObject({ items: [{ id: "com.example.post" }] });

    const asked = seen.find((s) => s.url.pathname.endsWith(TICKET_METHOD))!;
    const input = JSON.parse(asked.body!) as { instance: string; keyProof: string };
    expect(input.instance).toBe(PROJECT.id);
    const keyProof = await verified(input.keyProof);
    expect(keyProof.header).toMatchObject({ typ: "hv-key-proof+jwt", jwk: ticketKey.publicJwk() });
    expect(keyProof.claims).toMatchObject({
      aud: API,
      lxm: TICKET_METHOD,
      dpop_jkt: dpopKey.thumbprint(),
    });

    const call = seen.find((s) => s.url.origin === INSTANCE)!;
    expect(call.headers.authorization).toBe(`HV-Ticket ${ticket}`);
    const proof = await verified(call.headers["hv-ticket-proof"]!);
    expect(proof.header).toMatchObject({ typ: "hv-ticket-proof+jwt", jwk: ticketKey.publicJwk() });
    expect(proof.claims).toMatchObject({
      htm: "GET",
      htu: `${INSTANCE}/admin/lexicons`,
      hq: b64(call.url.search.slice(1)),
      bh: b64(""),
      ath: b64(ticket),
    });
    expect(proof.claims).not.toHaveProperty("ct");
  });

  it("signs the body of a write", async () => {
    const { client, seen } = await connect(
      {
        ...routes([ticketFor(now)]),
        "GET instance /admin/project": { status: 404, body: { error: "NoProject" } },
        "GET instance /admin/scripts/xrpc.query%3Acom.example.get": {
          status: 404,
          body: { error: "NotFound" },
        },
        "POST instance /admin/scripts": { body: { id: "xrpc.query:com.example.get" } },
      },
      ["read", "write", "destructive"],
    );
    const args = { project: "my-appview", id: "xrpc.query:com.example.get", body: "return {}" };
    const asked = out(await client.callTool({ name: "script_put", arguments: args }));
    expect(asked.preview).toContain("Creates the script");
    const r = await client.callTool({
      name: "script_put",
      arguments: { ...args, confirm: asked.confirm },
    });
    expect(r.isError, text(r)).toBeFalsy();
    const post = seen.find((s) => s.method === "POST" && s.url.origin === INSTANCE)!;
    const proof = await verified(post.headers["hv-ticket-proof"]!);
    expect(proof.claims).toMatchObject({
      htm: "POST",
      ct: "application/json",
      bh: b64(post.body!),
    });
  });

  it("keeps a ticket while it's fresh and renews one the instance refuses", async () => {
    const first = ticketFor(now, 60, "a");
    const second = ticketFor(now, 60, "b");
    let refused = false;
    const { client, seen } = await connect({
      ...routes([first, second]),
      "GET instance /admin/stats": (s) => {
        if (s.headers.authorization === `HV-Ticket ${first}` && !refused) {
          refused = true;
          return { status: 401, body: { error: "ticket_expired" } };
        }
        return { body: { total_records: 1, collections: [] } };
      },
      "GET instance /admin/jobs": { body: { jobs: [] } },
    });
    await client.callTool({ name: "jobs_list", arguments: { project: "my-appview" } });
    await client.callTool({ name: "jobs_list", arguments: { project: "my-appview" } });
    const tickets = () => seen.filter((s) => s.url.pathname.endsWith(TICKET_METHOD)).length;
    expect(tickets()).toBe(1);

    const overview = await client.callTool({
      name: "instance_overview",
      arguments: { project: "my-appview" },
    });
    expect(overview.isError, text(overview)).toBeFalsy();
    const statsCalls = seen.filter((s) => s.url.pathname === "/admin/stats");
    expect(statsCalls.map((s) => s.headers.authorization)).toEqual([
      `HV-Ticket ${first}`,
      `HV-Ticket ${second}`,
    ]);
    expect(tickets()).toBe(2);
  });

  it("asks for the role each tier needs and keeps a ticket per tier", async () => {
    const { client, seen } = await connect(
      {
        ...routes([]),
        "GET instance /admin/lexicons": { body: { lexicons: [] } },
        "GET instance /admin/lexicons/com.example.post": { status: 404, body: {} },
        "POST instance /admin/lexicons": { body: { id: "com.example.post" } },
        "GET instance /admin/lexicons/com.example.post/record-count": { body: { count: 0 } },
        "GET instance /admin/project": { status: 404, body: { error: "NoProject" } },
        "DELETE instance /admin/lexicons/com.example.post": { status: 202, body: { job_id: "j" } },
      },
      ["read", "write", "destructive"],
    );
    const project = { project: "my-appview" };
    await client.callTool({ name: "lexicons_list", arguments: project });
    await client.callTool({ name: "lexicons_list", arguments: project });
    const put = await client.callTool({
      name: "lexicon_put",
      arguments: { ...project, lexicon: { lexicon: 1, id: "com.example.post", defs: {} } },
    });
    expect(put.isError, text(put)).toBeFalsy();
    const ask = await client.callTool({
      name: "lexicon_delete",
      arguments: { ...project, id: "com.example.post" },
    });
    const del = await client.callTool({
      name: "lexicon_delete",
      arguments: { ...project, id: "com.example.post", confirm: out(ask).confirm },
    });
    expect(del.isError, text(del)).toBeFalsy();
    const asked = seen
      .filter((s) => s.url.pathname.endsWith(TICKET_METHOD))
      .map((s) => JSON.parse(s.body!).maxRole);
    expect(asked).toEqual(["member", "deployer", "admin"]);
  });

  it("offers tools whose routes need an admin ticket only with destructive tools allowed", async () => {
    const names = async (tiers: Tier[]) =>
      (await (await connect({}, tiers)).client.listTools()).tools.map((t) => t.name);
    const reads = await names(["read"]);
    const writes = await names(["read", "write"]);
    const all = await names(["read", "write", "destructive"]);
    for (const name of ["settings_list", "instance_project_get"]) {
      expect(reads).not.toContain(name);
      expect(all).toContain(name);
    }
    for (const name of ["dead_letter_retry", "job_control"]) {
      expect(writes).not.toContain(name);
      expect(all).toContain(name);
    }
    expect(writes).toContain("lexicon_put");
  });

  it("asks for an admin ticket for a read whose route needs one", async () => {
    const { client, seen } = await connect(
      {
        ...routes([]),
        "GET instance /admin/settings": { body: { settings: [] } },
        "GET instance /admin/feature-flags": { body: [] },
      },
      ["read", "write", "destructive"],
    );
    const r = await client.callTool({
      name: "settings_list",
      arguments: { project: "my-appview" },
    });
    expect(r.isError, text(r)).toBeFalsy();
    const asked = seen
      .filter((s) => s.url.pathname.endsWith(TICKET_METHOD))
      .map((s) => JSON.parse(s.body!).maxRole);
    expect(asked).toEqual(["admin"]);
  });

  const answering = (body: Record<string, unknown>) => ({
    [`POST /xrpc/${TICKET_METHOD}`]: {
      body: {
        ticket: ticketFor(now),
        expiresAt: now + 60,
        audience: `hpy:instance:${PROJECT.id}`,
        url: INSTANCE,
        ...body,
      },
    },
    "GET instance /admin/lexicons": { body: { lexicons: [] } },
  });

  for (const [what, body] of [
    ["a higher role", { role: "admin" }],
    ["a higher limit", { maxRole: "deployer" }],
    ["no limit at all", {}],
    ["an unknown role", { role: "owner" }],
  ] as const) {
    it(`sends nothing when the ticket comes back with ${what}`, async () => {
      const { client, seen } = await connect(answering(body));
      const r = await client.callTool({
        name: "lexicons_list",
        arguments: { project: "my-appview" },
      });
      expect(r.isError).toBe(true);
      expect(text(r)).toMatch(/^TicketRoleMismatch: .*limited to member/);
      expect(seen.some((s) => s.url.origin === INSTANCE)).toBe(false);
    });
  }

  it("accepts a ticket limited below the tier's cap", async () => {
    const { client } = await connect(answering({ maxRole: "member" }), ["read", "write"]);
    const r = await client.callTool({
      name: "lexicons_list",
      arguments: { project: "my-appview" },
    });
    expect(r.isError, text(r)).toBeFalsy();
  });

  it("explains a release too old for limited tickets", async () => {
    const { client } = await connect({
      [`POST /xrpc/${TICKET_METHOD}`]: {
        status: 409,
        body: { error: "UnsupportedRelease", message: "release predates role tickets" },
      },
    });
    const r = await client.callTool({ name: "jobs_list", arguments: { project: "my-appview" } });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(
      /^UnsupportedRelease: .*3\.0\.0-beta\.43 or later, or 3\.0\.0-beta\.52/,
    );
  });

  it("says why when HappyProto won't issue a ticket", async () => {
    const { client } = await connect({
      [`POST /xrpc/${TICKET_METHOD}`]: {
        status: 403,
        body: { error: "Forbidden", message: "Not your project." },
      },
    });
    const r = await client.callTool({ name: "jobs_list", arguments: { project: "my-appview" } });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/^Forbidden: Not your project\./);
  });
});

describe("project changes", () => {
  const all: Tier[] = ["read", "write", "destructive"];

  it("refuses a token confirmed for one project on another", async () => {
    const other = {
      ...PROJECT,
      id: "5d1e9a77-3c2b-4f10-8e61-7a9b0c4d2e33",
      slug: "other-view",
      url: "https://other-view.example.test",
    };
    const { client, seen } = await connect(
      {
        "GET /xrpc/at.happyproto.server.listInstances": { body: { instances: [PROJECT, other] } },
        "POST /xrpc/at.happyproto.server.stopInstance": { body: { jobId: "job-1" } },
        ...routes([ticketFor(now)]),
        "GET instance /admin/lexicons/com.example.post/record-count": { body: { count: 1 } },
      },
      all,
    );
    const stop = await client.callTool({
      name: "project_stop",
      arguments: { project: "my-appview" },
    });
    const wrongStop = await client.callTool({
      name: "project_stop",
      arguments: { project: "other-view", confirm: out(stop).confirm },
    });
    expect(wrongStop.isError).toBe(true);
    expect(text(wrongStop)).toContain("ConfirmationInvalid");

    const del = await client.callTool({
      name: "lexicon_delete",
      arguments: { project: "my-appview", id: "com.example.post" },
    });
    const wrongDel = await client.callTool({
      name: "lexicon_delete",
      arguments: { project: "other-view", id: "com.example.post", confirm: out(del).confirm },
    });
    expect(wrongDel.isError).toBe(true);
    expect(text(wrongDel)).toContain("ConfirmationInvalid");
    expect(seen.some((s) => s.url.pathname.endsWith("stopInstance"))).toBe(false);
    expect(seen.some((s) => s.method === "DELETE")).toBe(false);
  });

  it("stops only the project the person saw in the preview", async () => {
    const { client, seen } = await connect(
      { "POST /xrpc/at.happyproto.server.stopInstance": { body: { jobId: "job-1" } } },
      all,
    );
    const first = await client.callTool({
      name: "project_stop",
      arguments: { project: "my-appview" },
    });
    expect(out(first).status).toBe("confirmation_required");
    expect(out(first).preview).toContain("Stops my-appview (https://my-appview.example.test");
    expect(seen.some((s) => s.url.pathname.endsWith("stopInstance"))).toBe(false);

    const done = await client.callTool({
      name: "project_stop",
      arguments: { project: "my-appview", confirm: out(first).confirm },
    });
    expect(text(done)).toMatch(/^Stopping the project\. Follow it with operation_get \(job-1\)\./);
    const stop = seen.find((s) => s.url.pathname.endsWith("stopInstance"))!;
    expect(JSON.parse(stop.body!)).toMatchObject({ id: PROJECT.id });
    expect(JSON.parse(stop.body!).idempotencyKey).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("shows the price change before a plan change", async () => {
    const { client } = await connect(
      {
        "GET /xrpc/at.happyproto.server.listPlans": {
          body: {
            plans: [
              { id: "starter", name: "Starter", priceCents: 1500, currency: "usd" },
              { id: "pro", name: "Pro", priceCents: 4900, currency: "usd" },
            ],
          },
        },
      },
      all,
    );
    const r = await client.callTool({
      name: "project_plan_change",
      arguments: { project: "my-appview", plan: "pro" },
    });
    expect(out(r).preview).toContain("from Starter (15.00 USD a month) to Pro (49.00 USD a month)");
  });

  it("hands a Checkout link to the person instead of paying", async () => {
    const { client } = await connect(
      {
        "GET /xrpc/at.happyproto.server.checkSlug": { body: { available: true } },
        "GET /xrpc/at.happyproto.server.listPlans": {
          body: { plans: [{ id: "starter", name: "Starter", priceCents: 1500, currency: "usd" }] },
        },
        "POST /xrpc/at.happyproto.server.createInstance": {
          body: {
            reservation: { id: "r1" },
            checkout: { url: "https://checkout.example.test/c/1" },
          },
        },
      },
      all,
    );
    const args = { slug: "new-view", plan: "starter" };
    const first = await client.callTool({ name: "project_create", arguments: args });
    const done = await client.callTool({
      name: "project_create",
      arguments: { ...args, confirm: out(first).confirm },
    });
    expect(text(done)).toContain(
      "Give the person this Checkout link to open themselves: https://checkout.example.test/c/1",
    );
  });

  it("checks the slug before asking to create a project", async () => {
    const { client, seen } = await connect(
      {
        "GET /xrpc/at.happyproto.server.checkSlug": {
          body: { available: false, reason: "taken" },
        },
      },
      all,
    );
    const r = await client.callTool({
      name: "project_create",
      arguments: { slug: "new-view", plan: "starter" },
    });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/^SlugUnavailable: new-view isn't available: taken/);
    expect(seen.some((s) => s.url.pathname.endsWith("createInstance"))).toBe(false);
  });

  it("refuses to create a project when the plan's price changed since the preview", async () => {
    let cents = 1500;
    const { client, seen } = await connect(
      {
        "GET /xrpc/at.happyproto.server.checkSlug": { body: { available: true } },
        "GET /xrpc/at.happyproto.server.listPlans": () => ({
          body: { plans: [{ id: "starter", name: "Starter", priceCents: cents }] },
        }),
      },
      all,
    );
    const args = { slug: "new-view", plan: "starter" };
    const first = await client.callTool({ name: "project_create", arguments: args });
    expect(out(first).preview).toContain("Starter (15.00 USD a month)");
    cents = 2500;
    const r = await client.callTool({
      name: "project_create",
      arguments: { ...args, confirm: out(first).confirm },
    });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain("price changed since the preview");
    expect(seen.some((s) => s.url.pathname.endsWith("createInstance"))).toBe(false);
  });
});
