export const DEFAULT_API_URL = "https://api.happyproto.at";

/** The HappyProto MCP's own public API client on HappyProto's HappyView. */
export const BUILT_IN_CLIENT = {
  clientKey: "hvc_5a674ec78daa2a44da0ea3f7695c8c74",
  oauthClientId: "https://happyproto.at/oauth/mcp/client-metadata.json",
} as const;

export type Redirect = { kind: "loopback" } | { kind: "relay"; url: string };
export type StoreKind = "auto" | "keychain" | "file";

export interface Settings {
  apiUrl: string;
  /** The HappyProto MCP's API client on HappyProto's HappyView. */
  clientKey: string | undefined;
  oauthClientId: string | undefined;
  oauthScope: string;
  oauthRedirect: Redirect;
  store: StoreKind;
  configDir: string;
}

export type Env = Record<string, string | undefined>;

export class SettingsError extends Error {}

export function settingsFrom(env: Env, home: string): Settings {
  const get = (name: string) => {
    const v = env[name]?.trim();
    return v ? v : undefined;
  };
  const redirect = get("HAPPYPROTO_OAUTH_REDIRECT");
  const store = get("HAPPYPROTO_CREDENTIAL_STORE") ?? "auto";
  if (store !== "auto" && store !== "keychain" && store !== "file")
    throw new SettingsError("HAPPYPROTO_CREDENTIAL_STORE must be auto, keychain, or file");
  const apiUrl = (get("HAPPYPROTO_API_URL") ?? DEFAULT_API_URL).replace(/\/+$/, "");
  const builtIn = apiUrl === DEFAULT_API_URL ? BUILT_IN_CLIENT : undefined;
  return {
    apiUrl,
    clientKey: get("HAPPYPROTO_CLIENT_KEY") ?? builtIn?.clientKey,
    oauthClientId: get("HAPPYPROTO_OAUTH_CLIENT_ID") ?? builtIn?.oauthClientId,
    oauthScope: get("HAPPYPROTO_OAUTH_SCOPE") ?? "atproto",
    oauthRedirect:
      redirect === undefined || redirect === "loopback"
        ? { kind: "loopback" }
        : { kind: "relay", url: redirect },
    store,
    configDir:
      get("HAPPYPROTO_CONFIG_DIR") ??
      `${get("XDG_CONFIG_HOME") ?? `${home}/.config`}/happyproto-mcp`,
  };
}

/** The client registration sign-in needs, or why it can't start. */
export function clientOf(s: Settings): { clientKey: string; clientId: string } {
  if (!s.clientKey || !s.oauthClientId)
    throw new SettingsError(
      "Set HAPPYPROTO_CLIENT_KEY and HAPPYPROTO_OAUTH_CLIENT_ID to the HappyProto MCP's API client on this HappyProto API. The built-in client only works with https://api.happyproto.at.",
    );
  return { clientKey: s.clientKey, clientId: s.oauthClientId };
}
