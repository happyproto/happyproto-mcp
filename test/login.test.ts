import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SESSION_PIN_LXM } from "@happyview/oauth-client";
import { describe, expect, it } from "vitest";
import { HappyProtoClient } from "../src/auth/client.ts";
import { P256Key } from "../src/auth/keys.ts";
import { browserCommand, login } from "../src/auth/login.ts";
import { BUILT_IN_CLIENT, clientOf, settingsFrom } from "../src/settings.ts";
import { fileStore, type SecretStore, SessionStorage } from "../src/store.ts";
import { verified } from "./fake.ts";

const API = "https://api.example.test";
const PDS = "https://pds.example.test";
const HANDLE = "fixture-hpmcp.example.com";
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

/** A PDS, its authorization server, and HappyProto's HappyView, for one sign-in. */
async function network(iss = PDS, sub = DID) {
  const provisioned = await P256Key.generate();
  const realFetch = globalThis.fetch;
  const seen: {
    registration?: Record<string, unknown>;
    par?: URLSearchParams;
    page?: Promise<string>;
    stray?: Promise<number>;
  } = {};
  const json = (body: unknown, status = 200) => Response.json(body, { status });
  const fetchFn = (async (input: URL | RequestInfo, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.hostname === "127.0.0.1") return realFetch(input, init);
    const body = init?.body === undefined ? "" : String(init.body);
    switch (`${url.origin}${decodeURIComponent(url.pathname)}`) {
      case "https://dns.google/resolve":
        return json({
          Status: 0,
          Answer: [{ name: `_atproto.${HANDLE}.`, type: 16, TTL: 300, data: `"did=${DID}"` }],
        });
      case `https://${HANDLE}/.well-known/atproto-did`:
        return new Response(DID);
      case `https://plc.directory/${DID}`:
        return json({
          "@context": ["https://www.w3.org/ns/did/v1"],
          id: DID,
          alsoKnownAs: [`at://${HANDLE}`],
          verificationMethod: [],
          service: [
            { id: "#atproto_pds", type: "AtprotoPersonalDataServer", serviceEndpoint: PDS },
          ],
        });
      case `${PDS}/.well-known/oauth-protected-resource`:
        return json({ resource: PDS, authorization_servers: [PDS] });
      case `${PDS}/.well-known/oauth-authorization-server`:
        return json({
          issuer: PDS,
          authorization_endpoint: `${PDS}/oauth/authorize`,
          token_endpoint: `${PDS}/oauth/token`,
          pushed_authorization_request_endpoint: `${PDS}/oauth/par`,
        });
      case `${API}/oauth/dpop-keys`:
        return json({ provision_id: "prov-1", dpop_key: provisioned.toJwk(), confidential: true });
      case `${API}/oauth/client-assertion`:
        return json({
          client_assertion: "assertion",
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          kid: "k1",
        });
      case `${PDS}/oauth/par`:
        seen.par = new URLSearchParams(body);
        return json({ request_uri: "urn:request:1" }, 201);
      case `${PDS}/oauth/token`:
        return json({
          access_token: "at-1",
          refresh_token: "rt-1",
          scope: "atproto",
          sub,
          token_type: "DPoP",
        });
      case `${API}/oauth/sessions`:
        seen.registration = JSON.parse(body);
        return json({ session_id: "s1", did: DID, scopes: ["atproto"], ticket_pin: "pinned" });
    }
    return json({ error: "NotFound", message: `${url}` }, 404);
  }) as typeof fetch;

  const store = memoryStore();
  const client = new HappyProtoClient({
    instanceUrl: API,
    clientKey: "hvc_test",
    clientId: "https://client.example.test/metadata.json",
    redirectUri: "http://127.0.0.1/oauth/callback",
    storage: new SessionStorage(store, API),
    fetch: fetchFn,
  });
  const browser = (shown: string) => {
    expect(shown).toContain(`${PDS}/oauth/authorize?`);
    const back = new URL(seen.par!.get("redirect_uri")!);
    back.searchParams.set("code", "code-1");
    back.searchParams.set("state", seen.par!.get("state")!);
    back.searchParams.set("iss", iss);
    const stray = new URL(back);
    stray.searchParams.set("state", "not-this-sign-in");
    seen.stray = realFetch(stray).then((r) => r.status);
    seen.page = seen.stray.then(() => realFetch(back).then((r) => r.text()));
  };
  return { client, store, seen, provisioned, browser };
}

describe("login", () => {
  it("signs in through HappyView and pins a fresh ticket key to the session", async () => {
    const { client, store, seen, provisioned, browser } = await network();
    const signed = await login(client, {
      handle: `@${HANDLE}`,
      redirect: { kind: "loopback" },
      openBrowser: false,
      showUrl: browser,
    });
    expect(signed.session.did).toBe(DID);
    expect(signed.ticketKeyPinned).toBe(true);
    expect(seen.par!.get("client_assertion")).toBe("assertion");
    expect(seen.par!.get("redirect_uri")).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/oauth\/callback$/);

    const pin = await verified(String(seen.registration!.ticket_key_proof));
    expect(pin.header).toMatchObject({
      typ: "hv-key-proof+jwt",
      jwk: signed.ticketKey.publicJwk(),
    });
    expect(pin.claims).toMatchObject({
      aud: API,
      lxm: SESSION_PIN_LXM,
      dpop_jkt: provisioned.thumbprint(),
    });

    const again = await client.signedIn();
    expect(again?.session.did).toBe(DID);
    expect(again?.ticketKey.thumbprint()).toBe(signed.ticketKey.thumbprint());
    expect(again?.ticketKeyPinned).toBe(true);
    expect(store.held.size).toBe(1);
    expect(await seen.stray).toBe(404);
    expect(await seen.page).toContain("You're signed in");
    const keys = Object.keys(JSON.parse(store.held.get(API)!));
    expect(keys.filter((k) => k.startsWith("pending-auth"))).toEqual([]);
  });

  it("refuses a response from another authorization server", async () => {
    const { client, seen, store, browser } = await network("https://evil.example.test");
    await expect(
      login(client, {
        handle: HANDLE,
        redirect: { kind: "loopback" },
        openBrowser: false,
        showUrl: browser,
      }),
    ).rejects.toThrow("came from https://evil.example.test, not https://pds.example.test");
    expect(seen.registration).toBeUndefined();
    expect(await seen.page).toContain("Sign-in wasn't completed.");
    const keys = Object.keys(JSON.parse(store.held.get(API) ?? "{}"));
    expect(keys.filter((k) => k.startsWith("pending-auth"))).toEqual([]);
  });

  it("refuses a token issued for another account", async () => {
    const { client, seen, browser } = await network(PDS, "did:plc:otheraccountaaaaaaaaaaaa");
    await expect(
      login(client, {
        handle: HANDLE,
        redirect: { kind: "loopback" },
        openBrowser: false,
        showUrl: browser,
      }),
    ).rejects.toThrow("issued a token for did:plc:otheraccountaaaaaaaaaaaa instead of");
    expect(seen.registration).toBeUndefined();
  });

  it("puts the loopback port in state when a relay page carries the callback", async () => {
    const { client, seen } = await network();
    const pending = login(client, {
      handle: HANDLE,
      redirect: { kind: "relay", url: "https://relay.example.test/cb" },
      openBrowser: false,
      showUrl: () => {},
    });
    pending.catch(() => {});
    await expect.poll(() => seen.par).toBeDefined();
    expect(seen.par!.get("redirect_uri")).toBe("https://relay.example.test/cb");
    expect(seen.par!.get("state")).toMatch(/^\d+\.[0-9a-f]{32}$/);
  });

  it("opens only https pages, or pages on this machine, and never through a shell", () => {
    const url = "https://pds.example.test/oauth/authorize?a=1&b=2";
    expect(browserCommand(url, "win32")).toEqual([
      "rundll32",
      ["url.dll,FileProtocolHandler", url],
    ]);
    expect(browserCommand(url, "darwin")).toEqual(["open", [url]]);
    expect(browserCommand(url, "linux")).toEqual(["xdg-open", [url]]);
    expect(browserCommand("http://127.0.0.1:5351/x", "linux")[1]).toEqual([
      "http://127.0.0.1:5351/x",
    ]);
    for (const bad of ["http://pds.example.test/", "file:///etc/passwd", "javascript:alert(1)"])
      expect(() => browserCommand(bad, "win32"), bad).toThrow();
  });

  it("uses the built-in client for HappyProto's own API", () => {
    expect(clientOf(settingsFrom({}, "/nowhere"))).toEqual({
      clientKey: BUILT_IN_CLIENT.clientKey,
      clientId: "https://happyproto.at/oauth/mcp/client-metadata.json",
    });
    expect(BUILT_IN_CLIENT.clientKey).toMatch(/^hvc_[0-9a-f]{32}$/);
  });

  it("lets the environment override the built-in client", () => {
    const env = {
      HAPPYPROTO_CLIENT_KEY: "hvc_other",
      HAPPYPROTO_OAUTH_CLIENT_ID: "https://client.example.test/metadata.json",
    };
    expect(clientOf(settingsFrom(env, "/nowhere"))).toEqual({
      clientKey: "hvc_other",
      clientId: "https://client.example.test/metadata.json",
    });
  });

  it("needs a client registration for any other API", () => {
    expect(() =>
      clientOf(settingsFrom({ HAPPYPROTO_API_URL: "https://api.example.test" }, "/nowhere")),
    ).toThrow("Set HAPPYPROTO_CLIENT_KEY and HAPPYPROTO_OAUTH_CLIENT_ID");
  });
});

describe("session storage", () => {
  it("keeps everything in one secret, in a file only its owner can read", async () => {
    const dir = await mkdtemp(join(tmpdir(), "hpmcp-"));
    try {
      const store = fileStore(join(dir, "config"));
      const storage = new SessionStorage(store, API);
      await storage.set("a", "1");
      await storage.set("b", "2");
      await storage.delete("a");
      expect(await new SessionStorage(store, API).keys()).toEqual(["b"]);
      const file = join(dir, "config", `session-${Buffer.from(API).toString("base64url")}.json`);
      expect((await stat(file)).mode & 0o777).toBe(0o600);
      expect((await stat(join(dir, "config"))).mode & 0o777).toBe(0o700);
      await storage.clear();
      expect(await new SessionStorage(store, API).get("b")).toBeNull();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("never prints a key", async () => {
    const key = await P256Key.generate();
    expect(JSON.stringify({ key })).not.toContain(key.toJwk().d);
    expect(String(key)).toMatch(/^P256Key\(/);
  });
});

describe("settings", () => {
  it("reads the environment", () => {
    const s = settingsFrom(
      {
        HAPPYPROTO_API_URL: "http://localhost:5352/",
        HAPPYPROTO_OAUTH_REDIRECT: "https://relay.example.test/cb",
        XDG_CONFIG_HOME: "/x",
      },
      "/home/me",
    );
    expect(s).toMatchObject({
      apiUrl: "http://localhost:5352",
      oauthRedirect: { kind: "relay", url: "https://relay.example.test/cb" },
      configDir: "/x/happyproto-mcp",
      store: "auto",
    });
    expect(() => settingsFrom({ HAPPYPROTO_CREDENTIAL_STORE: "cloud" }, "/h")).toThrow();
  });
});
