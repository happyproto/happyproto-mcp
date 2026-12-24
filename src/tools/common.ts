import { AdminError, toolOn } from "@happyview/mcp";
import { z } from "zod";
import type { HappyProtoApi } from "../api.ts";

export const tool = toolOn<HappyProtoApi>();

export const projectRef = z
  .string()
  .min(1)
  .describe("The project: its slug (the subdomain, such as my-appview) or its id.");

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface Instance {
  id: string;
  slug: string;
  url: string;
  plan: string;
  state: string;
  version?: string;
  versionLabel?: string;
  role?: string;
  operation?: { kind: string; status: string; step?: string };
}

export async function instances(api: HappyProtoApi): Promise<Instance[]> {
  const out = await api.query<{ instances?: Instance[] }>("at.happyproto.server.listInstances");
  return out.instances ?? [];
}

/** A project by slug or id, among those the person owns or is on the team of. */
export async function findProject(api: HappyProtoApi, ref: string): Promise<Instance> {
  const all = await instances(api);
  const wanted = ref.trim().toLowerCase();
  const found = UUID.test(wanted)
    ? all.find((i) => i.id.toLowerCase() === wanted)
    : all.find((i) => i.slug.toLowerCase() === wanted);
  if (!found) {
    throw new AdminError(
      "NotFound",
      `No project ${ref} among yours. projects_list shows the ones you can reach.`,
      404,
      false,
    );
  }
  return found;
}

export const describeProject = (i: Instance) =>
  `${i.slug} (${i.url}, ${i.plan} plan, ${i.state}${i.version ? `, HappyView ${i.versionLabel ?? i.version}` : ""})`;

export const idempotencyKey = () => crypto.randomUUID();

export const asObject = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
