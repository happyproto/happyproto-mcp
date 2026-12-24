import { AdminClient, type Credentials, normalizeUrl, type OutgoingRequest } from "@happyview/mcp";
import type { HappyProtoApi } from "./api.ts";
import { keyProof, type P256Key, sha256b64url } from "./auth/keys.ts";

export const TICKET_METHOD = "at.happyproto.server.getManagementTicket";
export const TICKET_PROOF_TYP = "hv-ticket-proof+jwt";
const REFRESH_BEFORE_MS = 15_000;

interface Ticket {
  ticket: string;
  expiresAt: number;
  audience: string;
  url: string;
}

interface Held extends Ticket {
  /** By the local clock: when to fetch a new one. */
  staleAt: number;
  /** The key the ticket binds to, which signs its request proofs. */
  key: P256Key;
}

function ticketTimes(ticket: string): { iat: number; exp: number } | undefined {
  try {
    const claims = JSON.parse(
      Buffer.from(ticket.split(".")[1] ?? "", "base64url").toString("utf8"),
    );
    return typeof claims.iat === "number" && typeof claims.exp === "number"
      ? { iat: claims.iat, exp: claims.exp }
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Management tickets for one managed project: fetched from HappyProto, held
 * until shortly before they expire, and presented with a proof per request
 * signed by the ticket key HappyProto pinned to this session.
 */
export class TicketCredentials implements Credentials {
  readonly #api: HappyProtoApi;
  readonly #instance: string;
  readonly #ticketKey: () => Promise<P256Key>;
  readonly #now: () => number;
  #held: Promise<Held> | undefined;
  /** HappyProto's clock minus ours, learnt from each ticket's iat. */
  #skewMs = 0;

  constructor(
    api: HappyProtoApi,
    instance: string,
    ticketKey: () => Promise<P256Key>,
    now: () => number = Date.now,
  ) {
    this.#api = api;
    this.#instance = instance;
    this.#ticketKey = ticketKey;
    this.#now = now;
  }

  async #fetch(): Promise<Held> {
    const session = await this.#api.session();
    const key = await this.#ticketKey();
    const proof = await keyProof(
      key,
      this.#api.url,
      TICKET_METHOD,
      await session.dpopKeyThumbprint(),
      this.#now() + this.#skewMs,
    );
    const ticket = await this.#api.procedure<Ticket>(TICKET_METHOD, {
      instance: this.#instance,
      keyProof: proof,
    });
    const receivedAt = this.#now();
    const times = ticketTimes(ticket.ticket);
    if (times) {
      this.#skewMs = times.iat * 1000 - receivedAt;
      return {
        ...ticket,
        key,
        staleAt: receivedAt + (times.exp - times.iat) * 1000 - REFRESH_BEFORE_MS,
      };
    }
    return { ...ticket, key, staleAt: ticket.expiresAt * 1000 - this.#skewMs - REFRESH_BEFORE_MS };
  }

  async ticket(): Promise<Held> {
    const held = this.#held;
    if (held) {
      const t = await held.catch(() => undefined);
      if (t && t.staleAt > this.#now()) return t;
      if (this.#held !== held) return this.ticket();
    }
    const asked = this.#fetch();
    this.#held = asked;
    asked.catch(() => {
      if (this.#held === asked) this.#held = undefined;
    });
    return asked;
  }

  async headers(req: OutgoingRequest): Promise<Record<string, string>> {
    const { ticket, key } = await this.ticket();
    const proof = await key.sign(TICKET_PROOF_TYP, {
      htm: req.method,
      htu: `${req.url.origin}${req.url.pathname}`,
      hq: sha256b64url(req.url.search.replace(/^\?/, "")),
      ...(req.contentType ? { ct: req.contentType } : {}),
      bh: sha256b64url(req.body ?? new Uint8Array()),
      ath: sha256b64url(ticket),
      iat: Math.floor((this.#now() + this.#skewMs) / 1000),
      jti: crypto.randomUUID(),
    });
    return { authorization: `HV-Ticket ${ticket}`, "hv-ticket-proof": proof };
  }

  async renew(): Promise<boolean> {
    this.#held = undefined;
    return true;
  }
}

/** An admin client for a managed project's instance, at the URL its ticket names. */
/**
 * The admin client for one managed project. Built again when HappyProto's
 * ticket names a different URL for the instance, as after it moves.
 */
export function managedInstance(
  api: HappyProtoApi,
  instance: string,
  ticketKey: () => Promise<P256Key>,
  options: { fetch?: typeof fetch; insecure?: boolean } = {},
): () => Promise<AdminClient> {
  const credentials = new TicketCredentials(api, instance, ticketKey);
  let admin: AdminClient | undefined;
  return async () => {
    const { url } = await credentials.ticket();
    if (admin?.url !== normalizeUrl(url, options.insecure)) {
      admin = new AdminClient({
        url,
        credentials,
        ...(options.fetch ? { fetch: options.fetch } : {}),
        ...(options.insecure ? { insecure: true } : {}),
      });
    }
    return admin;
  };
}
