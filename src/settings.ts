export const DEFAULT_API_URL = "https://api.happyproto.at";

export type Redirect = { kind: "loopback" } | { kind: "relay"; url: string };
export type StoreKind = "auto" | "keychain" | "file";

export interface Settings {
  apiUrl: string;
  /** The HappyProto MCP's API client on HappyProto's HappyView. */
  clientKey: string | undefined;
  oauthClientId: string | undefined;
  oauthScope: string;
  oauthRedirect: Redirect;
  /** assertion: a confidential client whose assertions HappyView signs. none: a public one. */
  oauthClientAuth: "assertion" | "none";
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
  const auth = get("HAPPYPROTO_OAUTH_CLIENT_AUTH") ?? "assertion";
  if (auth !== "assertion" && auth !== "none")
    throw new SettingsError("HAPPYPROTO_OAUTH_CLIENT_AUTH must be assertion or none");
  const store = get("HAPPYPROTO_CREDENTIAL_STORE") ?? "auto";
  if (store !== "auto" && store !== "keychain" && store !== "file")
    throw new SettingsError("HAPPYPROTO_CREDENTIAL_STORE must be auto, keychain, or file");
  return {
    apiUrl: (get("HAPPYPROTO_API_URL") ?? DEFAULT_API_URL).replace(/\/+$/, ""),
    clientKey: get("HAPPYPROTO_CLIENT_KEY"),
    oauthClientId: get("HAPPYPROTO_OAUTH_CLIENT_ID"),
    oauthScope: get("HAPPYPROTO_OAUTH_SCOPE") ?? "atproto",
    oauthRedirect:
      redirect === undefined || redirect === "loopback"
        ? { kind: "loopback" }
        : { kind: "relay", url: redirect },
    oauthClientAuth: auth,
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
      "Set HAPPYPROTO_CLIENT_KEY and HAPPYPROTO_OAUTH_CLIENT_ID to the HappyProto MCP's API client.",
    );
  return { clientKey: s.clientKey, clientId: s.oauthClientId };
}
