import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { P256Key, type PrivateJwk } from "./auth/keys.ts";
import type { Settings } from "./settings.ts";

/** A signed-in session on HappyProto's HappyView, and the key HappyProto pinned to it. */
export interface Session {
  apiUrl: string;
  did: string;
  handle: string | null;
  scopes: string;
  accessToken: string;
  dpopKey: P256Key;
  ticketKey: P256Key;
  /** Whether HappyProto pinned the ticket key; without it, project tools can't get tickets. */
  ticketKeyPinned: boolean;
}

interface Stored {
  v: 1;
  apiUrl: string;
  did: string;
  handle: string | null;
  scopes: string;
  accessToken: string;
  dpopKey: PrivateJwk;
  ticketKey: PrivateJwk;
  ticketKeyPinned: boolean;
}

export interface SecretStore {
  readonly where: string;
  get(account: string): Promise<string | null>;
  set(account: string, secret: string): Promise<void>;
  delete(account: string): Promise<void>;
}

export class StoreError extends Error {}

const SERVICE = "happyproto-mcp";

type Entry = {
  getPassword(): string | null | undefined;
  setPassword(s: string): void;
  deletePassword(): boolean | undefined;
};

/** The OS keychain, through @napi-rs/keyring. */
export async function keychain(): Promise<SecretStore> {
  let Entry: new (service: string, account: string) => Entry;
  try {
    ({ Entry } = (await import("@napi-rs/keyring")) as unknown as {
      Entry: new (service: string, account: string) => Entry;
    });
  } catch (e) {
    throw new StoreError(`the OS keychain isn't available here: ${(e as Error).message}`);
  }
  return {
    where: "the OS keychain",
    async get(account) {
      try {
        return new Entry(SERVICE, account).getPassword() ?? null;
      } catch (e) {
        if (/no matching entry|NoEntry/i.test(String(e))) return null;
        throw new StoreError(`couldn't read the OS keychain: ${(e as Error).message}`);
      }
    },
    async set(account, secret) {
      try {
        new Entry(SERVICE, account).setPassword(secret);
      } catch (e) {
        throw new StoreError(`couldn't write the OS keychain: ${(e as Error).message}`);
      }
    },
    async delete(account) {
      try {
        new Entry(SERVICE, account).deletePassword();
      } catch (e) {
        if (!/no matching entry|NoEntry/i.test(String(e)))
          throw new StoreError(`couldn't write the OS keychain: ${(e as Error).message}`);
      }
    },
  };
}

/** One file per account, readable only by its owner. */
export function fileStore(dir: string): SecretStore {
  const path = (account: string) =>
    join(dir, `session-${Buffer.from(account).toString("base64url")}.json`);
  return {
    where: dir,
    async get(account) {
      try {
        return await readFile(path(account), "utf8");
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
        throw new StoreError(`couldn't read ${path(account)}: ${(e as Error).message}`);
      }
    },
    async set(account, secret) {
      await mkdir(dir, { recursive: true, mode: 0o700 });
      await writeFile(path(account), secret, { mode: 0o600 });
      await chmod(path(account), 0o600);
    },
    async delete(account) {
      await rm(path(account), { force: true });
    },
  };
}

export async function storeFor(s: Settings): Promise<SecretStore> {
  if (s.store === "file") return fileStore(s.configDir);
  try {
    return await keychain();
  } catch (e) {
    if (s.store === "keychain") throw e;
    return fileStore(s.configDir);
  }
}

export async function saveSession(store: SecretStore, session: Session): Promise<void> {
  const stored: Stored = {
    v: 1,
    apiUrl: session.apiUrl,
    did: session.did,
    handle: session.handle,
    scopes: session.scopes,
    accessToken: session.accessToken,
    dpopKey: session.dpopKey.toJwk(),
    ticketKey: session.ticketKey.toJwk(),
    ticketKeyPinned: session.ticketKeyPinned,
  };
  await store.set(session.apiUrl, JSON.stringify(stored));
}

export async function loadSession(store: SecretStore, apiUrl: string): Promise<Session | null> {
  const raw = await store.get(apiUrl);
  if (raw === null) return null;
  let s: Stored;
  try {
    s = JSON.parse(raw) as Stored;
  } catch {
    throw new StoreError(`the stored session in ${store.where} is unreadable; sign in again`);
  }
  if (s.v !== 1 || s.apiUrl !== apiUrl)
    throw new StoreError(
      `the stored session in ${store.where} is from another version; sign in again`,
    );
  return {
    apiUrl: s.apiUrl,
    did: s.did,
    handle: s.handle,
    scopes: s.scopes,
    accessToken: s.accessToken,
    dpopKey: await P256Key.fromJwk(s.dpopKey),
    ticketKey: await P256Key.fromJwk(s.ticketKey),
    ticketKeyPinned: s.ticketKeyPinned,
  };
}
