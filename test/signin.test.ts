import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { P256Key } from "../src/auth/keys.ts";
import { settingsFrom } from "../src/settings.ts";
import { serve } from "../src/signin.ts";
import { type SecretStore, SessionStorage } from "../src/store.ts";
import { API } from "./fake.ts";

const DID = "did:plc:fixtureuseraaaaaaaaaaaaa";

function memoryStore(): SecretStore & { held: Map<string, string> } {
  const held = new Map<string, string>();
  return {
    held,
    where: "memory",
    get: async (k) => held.get(k) ?? null,
    set: async (k, v) => void held.set(k, v),
    delete: async (k) => void held.delete(k),
  };
}

/** What `happyproto-mcp login` leaves in storage, written the way another process would. */
async function signInAs(storage: SessionStorage, token: string) {
  const dpop = await P256Key.generate();
  const ticket = await P256Key.generate();
  await storage.set(
    `happyview:session:${DID}`,
    JSON.stringify({
      did: DID,
      dpopKey: dpop.toJwk(),
      accessToken: token,
      clientKey: "hvc_test",
      instanceUrl: API,
    }),
  );
  await storage.set("happyproto-mcp:ticket-key", JSON.stringify(ticket.toJwk()));
  await storage.set("happyproto-mcp:ticket-key-pinned", "true");
  await storage.set("happyproto-mcp:did", DID);
}

describe("SessionStorage", () => {
  it("keeps entries another process wrote since this one read", async () => {
    const store = memoryStore();
    const mine = new SessionStorage(store, API);
    const theirs = new SessionStorage(store, API);
    expect(await mine.get("a")).toBeNull();
    await theirs.set("b", "2");
    await mine.set("a", "1");
    expect(JSON.parse(store.held.get(API)!)).toEqual({ a: "1", b: "2" });
  });

  it("says whether a reload found something new", async () => {
    const store = memoryStore();
    const mine = new SessionStorage(store, API);
    const theirs = new SessionStorage(store, API);
    await mine.set("a", "1");
    expect(await mine.reload()).toBe(false);
    await theirs.set("a", "2");
    expect(await mine.reload()).toBe(true);
    expect(await mine.get("a")).toBe("2");
  });
});

describe("the running server", () => {
  it("switches to a sign-in made in another process when a call is refused", async () => {
    const store = memoryStore();
    const env = {
      HAPPYPROTO_API_URL: API,
      HAPPYPROTO_CLIENT_KEY: "hvc_test",
      HAPPYPROTO_OAUTH_CLIENT_ID: "https://api.example.test/client-metadata.json",
    };
    const settings = settingsFrom(env, "/home/fixture");
    const login = new SessionStorage(store, API);
    await signInAs(login, "old");

    const tokens: string[] = [];
    const fetchFn = (async (_input: URL | RequestInfo, init?: RequestInit) => {
      const auth = new Headers(init?.headers as HeadersInit).get("authorization") ?? "";
      tokens.push(auth);
      return auth === "DPoP new"
        ? Response.json({ did: DID })
        : Response.json({ error: "AuthRequired", message: "Session revoked." }, { status: 401 });
    }) as typeof fetch;

    const server = serve({
      settings,
      storage: new SessionStorage(store, API),
      tiers: new Set(["read"]),
      fetch: fetchFn,
    });
    const client = new Client({ name: "test", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), client.connect(b)]);

    const before = await client.callTool({ name: "account_get", arguments: {} });
    expect(before.isError).toBe(true);

    await signInAs(login, "new");
    const after = await client.callTool({ name: "account_get", arguments: {} });
    expect(after.isError, JSON.stringify(after.content)).toBeFalsy();
    expect(tokens.slice(-2)).toEqual(["DPoP old", "DPoP new"]);
  });
});
