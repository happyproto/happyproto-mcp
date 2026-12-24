import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SESSION_PIN_LXM } from "../src/auth/happyview.ts";
import { P256Key } from "../src/auth/keys.ts";
import { login } from "../src/auth/login.ts";
import type { Resolved } from "../src/auth/resolve.ts";
import { settingsFrom } from "../src/settings.ts";
import { fileStore, loadSession, saveSession } from "../src/store.ts";
import { verified } from "./fake.ts";

const API = "https://api.example.test";
const PDS = "https://pds.example.test";
const DID = "did:plc:fixtureuser000000000000";

const resolved: Resolved = {
  did: DID,
  handle: "fixture.example.test",
  pds: PDS,
  auth: {
    issuer: PDS,
    parEndpoint: `${PDS}/oauth/par`,
    authorizationEndpoint: `${PDS}/oauth/authorize`,
    tokenEndpoint: `${PDS}/oauth/token`,
  },
};

const settings = settingsFrom(
  {
    HAPPYPROTO_API_URL: API,
    HAPPYPROTO_CLIENT_KEY: "hvc_test",
    HAPPYPROTO_OAUTH_CLIENT_ID: "https://client.example.test/metadata.json",
  },
  "/nowhere",
);

afterEach(() => vi.unstubAllGlobals());

describe("login", () => {
  it("signs in, registers the session with HappyView, and pins a ticket key", async () => {
    const provisioned = await P256Key.generate();
    const realFetch = globalThis.fetch;
    const forms: Record<string, URLSearchParams> = {};
    let registration: Record<string, unknown> = {};
    let parTries = 0;
    vi.stubGlobal("fetch", async (input: URL | string, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.hostname === "127.0.0.1") return realFetch(input, init);
      const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
        new Response(JSON.stringify(body), { status, headers });
      const body = String(init?.body ?? "");
      switch (`${url.origin}${url.pathname}`) {
        case `${API}/oauth/dpop-keys`:
          return json({ provision_id: "prov-1", dpop_key: provisioned.toJwk() });
        case `${API}/oauth/client-assertion`:
          return json({ client_assertion: "assertion" });
        case `${API}/oauth/sessions`:
          registration = JSON.parse(body);
          return json({ session_id: "s1", did: DID, scopes: ["atproto"], ticket_pin: "pinned" });
        case `${PDS}/oauth/par`:
          forms.par = new URLSearchParams(body);
          if (parTries++ === 0)
            return json({ error: "use_dpop_nonce" }, 400, { "dpop-nonce": "pds-nonce" });
          return json({ request_uri: "urn:request:1" }, 201);
        case `${PDS}/oauth/token`:
          forms.token = new URLSearchParams(body);
          return json({
            access_token: "at-1",
            refresh_token: "rt-1",
            scope: "atproto",
            sub: DID,
            expires_in: 3600,
          });
      }
      return json({ error: "NotFound" }, 404);
    });

    const session = await login(
      settings,
      { resolve: async () => resolved },
      {
        identifier: "@fixture.example.test",
        openBrowser: false,
        showUrl: (shown) => {
          expect(shown).toBe(
            `${PDS}/oauth/authorize?client_id=https%3A%2F%2Fclient.example.test%2Fmetadata.json&request_uri=urn%3Arequest%3A1`,
          );
          const back = new URL(forms.par!.get("redirect_uri")!);
          back.searchParams.set("code", "code-1");
          back.searchParams.set("state", forms.par!.get("state")!);
          back.searchParams.set("iss", PDS);
          void realFetch(back);
        },
      },
    );

    expect(forms.par!.get("login_hint")).toBe("fixture.example.test");
    expect(forms.par!.get("client_assertion")).toBe("assertion");
    expect(forms.token!.get("code")).toBe("code-1");
    expect(session).toMatchObject({
      apiUrl: API,
      did: DID,
      accessToken: "at-1",
      ticketKeyPinned: true,
    });
    expect(session.dpopKey.thumbprint()).toBe(provisioned.thumbprint());

    expect(registration).toMatchObject({
      provision_id: "prov-1",
      did: DID,
      access_token: "at-1",
      refresh_token: "rt-1",
    });
    const pin = await verified(String(registration.ticket_key_proof));
    expect(pin.header).toMatchObject({
      typ: "hv-key-proof+jwt",
      jwk: session.ticketKey.publicJwk(),
    });
    expect(pin.claims).toMatchObject({
      aud: API,
      lxm: SESSION_PIN_LXM,
      dpop_jkt: provisioned.thumbprint(),
    });
  });

  it("needs the MCP's client registration", async () => {
    const bare = settingsFrom({}, "/nowhere");
    await expect(
      login(
        bare,
        { resolve: async () => resolved },
        { identifier: "x", openBrowser: false, showUrl: () => {} },
      ),
    ).rejects.toThrow("Set HAPPYPROTO_CLIENT_KEY and HAPPYPROTO_OAUTH_CLIENT_ID");
  });
});

describe("the stored session", () => {
  it("round-trips through a file only its owner can read", async () => {
    const dir = await mkdtemp(join(tmpdir(), "hpmcp-"));
    try {
      const store = fileStore(join(dir, "config"));
      const session = {
        apiUrl: API,
        did: DID,
        handle: null,
        scopes: "atproto",
        accessToken: "at-1",
        dpopKey: await P256Key.generate(),
        ticketKey: await P256Key.generate(),
        ticketKeyPinned: true,
      };
      await saveSession(store, session);
      const back = await loadSession(store, API);
      expect(back?.ticketKey.thumbprint()).toBe(session.ticketKey.thumbprint());
      expect(back?.dpopKey.thumbprint()).toBe(session.dpopKey.thumbprint());
      expect(await loadSession(store, "https://other.example.test")).toBeNull();
      const file = join(dir, "config", `session-${Buffer.from(API).toString("base64url")}.json`);
      expect((await stat(file)).mode & 0o777).toBe(0o600);
      expect((await stat(join(dir, "config"))).mode & 0o777).toBe(0o700);
      await store.delete(API);
      expect(await loadSession(store, API)).toBeNull();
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
      oauthClientAuth: "assertion",
      configDir: "/x/happyproto-mcp",
      store: "auto",
    });
    expect(() => settingsFrom({ HAPPYPROTO_CREDENTIAL_STORE: "cloud" }, "/h")).toThrow();
  });
});
