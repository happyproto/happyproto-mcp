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
 * Each write re-reads the secret first, so a sign-in saved by another process
 * isn't overwritten with what this one read earlier.
 */
export class SessionStorage implements StorageAdapter {
  readonly #store: SecretStore;
  readonly #account: string;
  #raw: string | null | undefined;
  #entries: Promise<Record<string, string>> | undefined;
  #writes: Promise<unknown> = Promise.resolve();

  constructor(store: SecretStore, account: string) {
    this.#store = store;
    this.#account = account;
  }

  get where(): string {
    return this.#store.where;
  }

  async #read(): Promise<Record<string, string>> {
    const raw = await this.#store.get(this.#account);
    this.#raw = raw;
    if (raw === null) return {};
    try {
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === "object") return parsed as Record<string, string>;
    } catch {}
    throw new StoreError(`the stored session in ${this.#store.where} is unreadable; sign in again`);
  }

  #load(): Promise<Record<string, string>> {
    this.#entries ??= this.#read();
    this.#entries.catch(() => {
      this.#entries = undefined;
    });
    return this.#entries;
  }

  #write(change: (entries: Record<string, string>) => boolean): Promise<void> {
    const done = this.#writes.then(async () => {
      const entries = await this.#read();
      if (change(entries)) {
        const raw = JSON.stringify(entries);
        await this.#store.set(this.#account, raw);
        this.#raw = raw;
      }
      this.#entries = Promise.resolve(entries);
    });
    this.#writes = done.catch(() => {});
    return done;
  }

  async get(key: string): Promise<string | null> {
    return (await this.#load())[key] ?? null;
  }

  set(key: string, value: string): Promise<void> {
    return this.#write((entries) => {
      entries[key] = value;
      return true;
    });
  }

  delete(key: string): Promise<void> {
    return this.#write((entries) => {
      if (!(key in entries)) return false;
      delete entries[key];
      return true;
    });
  }

  /** Reads the secret again: whether it changed since this process last read or wrote it. */
  async reload(): Promise<boolean> {
    await this.#writes;
    const before = this.#raw;
    this.#entries = this.#read();
    await this.#entries;
    return this.#raw !== before;
  }

  async keys(): Promise<string[]> {
    return Object.keys(await this.#load());
  }

  async clear(): Promise<void> {
    await this.#writes;
    await this.#store.delete(this.#account);
    this.#raw = null;
    this.#entries = Promise.resolve({});
  }
}
