import { chmod, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { StorageAdapter } from "@happyview/oauth-client";
import type { Settings } from "./settings.ts";

/** Where one secret lives: the OS keychain, or a file only its owner can read. */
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
type EntryCtor = new (service: string, account: string) => Entry;

const missing = (e: unknown) => /no matching entry|NoEntry/i.test(String(e));

export async function keychain(): Promise<SecretStore> {
  let Entry: EntryCtor;
  try {
    ({ Entry } = (await import("@napi-rs/keyring")) as unknown as { Entry: EntryCtor });
  } catch (e) {
    throw new StoreError(`the OS keychain isn't available here: ${(e as Error).message}`);
  }
  const fail = (what: string, e: unknown) =>
    new StoreError(`couldn't ${what} the OS keychain: ${(e as Error).message}`);
  return {
    where: "the OS keychain",
    async get(account) {
      try {
        return new Entry(SERVICE, account).getPassword() ?? null;
      } catch (e) {
        if (missing(e)) return null;
        throw fail("read", e);
      }
    },
    async set(account, secret) {
      try {
        new Entry(SERVICE, account).setPassword(secret);
      } catch (e) {
        throw fail("write", e);
      }
    },
    async delete(account) {
      try {
        new Entry(SERVICE, account).deletePassword();
      } catch (e) {
        if (!missing(e)) throw fail("write", e);
      }
    },
  };
}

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

/**
 * The OAuth client's storage, and this server's own entries, kept together
 * as one secret per HappyProto API: its sessions hold tokens and private keys.
 */
export class SessionStorage implements StorageAdapter {
  readonly #store: SecretStore;
  readonly #account: string;
  #entries: Promise<Record<string, string>> | undefined;

  constructor(store: SecretStore, account: string) {
    this.#store = store;
    this.#account = account;
  }

  get where(): string {
    return this.#store.where;
  }

  #load(): Promise<Record<string, string>> {
    this.#entries ??= this.#store.get(this.#account).then((raw) => {
      if (raw === null) return {};
      try {
        const parsed: unknown = JSON.parse(raw);
        if (parsed && typeof parsed === "object") return parsed as Record<string, string>;
      } catch {}
      throw new StoreError(
        `the stored session in ${this.#store.where} is unreadable; sign in again`,
      );
    });
    return this.#entries;
  }

  async get(key: string): Promise<string | null> {
    return (await this.#load())[key] ?? null;
  }

  async set(key: string, value: string): Promise<void> {
    const entries = await this.#load();
    entries[key] = value;
    await this.#store.set(this.#account, JSON.stringify(entries));
  }

  async delete(key: string): Promise<void> {
    const entries = await this.#load();
    if (!(key in entries)) return;
    delete entries[key];
    await this.#store.set(this.#account, JSON.stringify(entries));
  }

  /** Forget what was read, so the next read sees a session saved by another process. */
  reload(): void {
    this.#entries = undefined;
  }

  async keys(): Promise<string[]> {
    return Object.keys(await this.#load());
  }

  async clear(): Promise<void> {
    this.#entries = Promise.resolve({});
    await this.#store.delete(this.#account);
  }
}
