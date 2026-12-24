import { Limiter } from "@happyview/mcp";
import { HappyViewSession, importJwk } from "@happyview/oauth-client";
import { describe, expect, it } from "vitest";
import { HappyProtoApi } from "../src/api.ts";
import { P256Key } from "../src/auth/keys.ts";
import { TICKET_METHOD, TicketCredentials } from "../src/tickets.ts";
import { API, INSTANCE, ticketFor, verified } from "./fake.ts";

async function sessionWith(token: string, fetchFn: typeof fetch) {
  const key = await P256Key.generate();
  return new HappyViewSession({
    did: "did:plc:fixtureuseraaaaaaaaaaaaa",
    dpopKey: await importJwk(key.toJwk() as JsonWebKey),
    accessToken: token,
    clientKey: "hvc_test",
    instanceUrl: API,
    fetch: fetchFn,
  });
}

describe("signing in again while the server runs", () => {
  it("retries a refused call once with the newly stored session", async () => {
    const tokens: string[] = [];
    const fetchFn = (async (_input: URL | RequestInfo, init?: RequestInit) => {
      const auth = new Headers(init?.headers as HeadersInit).get("authorization") ?? "";
      tokens.push(auth);
      return auth === "DPoP new"
        ? Response.json({ instances: [] })
        : Response.json({ error: "AuthRequired", message: "Session revoked." }, { status: 401 });
    }) as typeof fetch;
    let current = await sessionWith("old", fetchFn);
    const fresh = await sessionWith("new", fetchFn);
    const api = new HappyProtoApi({
      url: API,
      session: async () => current,
      renew: async () => {
        current = fresh;
        return true;
      },
      limiter: new Limiter(1),
    });
    expect(await api.query("at.happyproto.server.listInstances")).toEqual({ instances: [] });
    expect(tokens).toEqual(["DPoP old", "DPoP new"]);
  });

  it("gives up after one renewal, pointing at login", async () => {
    const fetchFn = (async () =>
      Response.json(
        { error: "AuthRequired", message: "Session revoked." },
        { status: 401 },
      )) as typeof fetch;
    const session = await sessionWith("old", fetchFn);
    let renewals = 0;
    const api = new HappyProtoApi({
      url: API,
      session: async () => session,
      renew: async () => {
        renewals++;
        return false;
      },
      limiter: new Limiter(1),
    });
    await expect(api.query("at.happyproto.actor.getAccount")).rejects.toThrow(
      "run `happyproto-mcp login` again",
    );
    expect(renewals).toBe(1);
  });

  it("binds the next ticket to the new session's ticket key", async () => {
    const now = Math.floor(Date.now() / 1000);
    const asked: string[] = [];
    const fetchFn = (async (_input: URL | RequestInfo, init?: RequestInit) => {
      asked.push(JSON.parse(String(init?.body)).keyProof);
      return Response.json({
        ticket: ticketFor(now, 60, `t${asked.length}`),
        expiresAt: now + 60,
        audience: "a",
        role: "member",
        url: INSTANCE,
      });
    }) as typeof fetch;
    const session = await sessionWith("t", fetchFn);
    const api = new HappyProtoApi({
      url: API,
      session: async () => session,
      limiter: new Limiter(1),
    });
    const first = await P256Key.generate();
    const second = await P256Key.generate();
    let key = first;
    const credentials = new TicketCredentials(api, "instance-id", async () => key, "member");
    const request = {
      method: "GET" as const,
      url: new URL(`${INSTANCE}/admin/stats`),
      body: undefined,
      contentType: undefined,
    };

    const before = await verified((await credentials.headers(request))["hv-ticket-proof"]!);
    expect(before.header.jwk).toMatchObject(first.publicJwk());
    key = second;
    await credentials.renew();
    const after = await verified((await credentials.headers(request))["hv-ticket-proof"]!);
    expect(after.header.jwk).toMatchObject(second.publicJwk());
    expect((await verified(asked[1]!)).header.jwk).toMatchObject(second.publicJwk());
    expect((await verified(asked[1]!)).claims.lxm).toBe(TICKET_METHOD);
  });
});
