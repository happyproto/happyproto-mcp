import { z } from "zod";
import { asObject, describeProject, findProject, instances, projectRef, tool } from "./common.ts";

export const accountGet = tool({
  name: "account_get",
  title: "Account",
  description:
    "The signed-in person's HappyProto account: whether they're a customer, how many projects they have, recently deleted projects, suspension, and a billing summary.",
  tier: "read",
  input: {},
  run: async ({ api }) => {
    const account = await api.query("at.happyproto.actor.getAccount");
    const count = typeof account.instanceCount === "number" ? account.instanceCount : undefined;
    return {
      summary: `${account.isCustomer ? "A HappyProto customer" : "Not a HappyProto customer yet"}${count !== undefined ? `, with ${count} project${count === 1 ? "" : "s"}` : ""}${account.suspended ? ". The account is suspended" : ""}.`,
      data: { account },
    };
  },
});

export const notificationsList = tool({
  name: "notifications_list",
  title: "Notifications",
  description:
    "The person's HappyProto notices, newest first: owner notices about their projects and maintenance notices.",
  tier: "read",
  input: {
    unread_only: z.boolean().default(false).describe("Only notices not read yet."),
    limit: z.number().int().min(1).max(100).default(25),
    cursor: z.string().optional().describe("The cursor a previous page answered."),
  },
  run: async ({ api }, { unread_only, limit, cursor }) => {
    const out = await api.query("at.happyproto.actor.listNotifications", {
      unreadOnly: unread_only,
      limit,
      cursor,
    });
    const items = Array.isArray(out.notifications) ? out.notifications : [];
    return {
      summary: `${items.length} notices${typeof out.unreadCount === "number" ? `, ${out.unreadCount} unread` : ""}.`,
      data: { items, cursor: out.cursor ?? null, unread_count: out.unreadCount ?? null },
    };
  },
});

export const organizationsList = tool({
  name: "organizations_list",
  title: "Organizations",
  description:
    "The organizations the person belongs to, with their roles in each and how many projects each holds.",
  tier: "read",
  input: {},
  run: async ({ api }) => {
    const out = await api.query("at.happyproto.group.list");
    const items = Array.isArray(out.groups) ? out.groups : [];
    return { summary: `${items.length} organizations.`, data: { items } };
  },
});

export const organizationGet = tool({
  name: "organization_get",
  title: "Organization",
  description: "One organization: its members and their roles, and its projects.",
  tier: "read",
  input: {
    did: z.string().startsWith("did:").describe("The organization's DID, from organizations_list."),
  },
  run: async ({ api }, { did }) => {
    const out = await api.query("at.happyproto.group.get", { did });
    return { summary: "The organization.", data: { organization: asObject(out.group) } };
  },
});

export const plansList = tool({
  name: "plans_list",
  title: "Plans",
  description:
    "The plans a project can be on: resources, price, included records, seats, and log retention.",
  tier: "read",
  input: {},
  run: async ({ api }) => {
    const out = await api.query("at.happyproto.server.listPlans");
    const items = Array.isArray(out.plans) ? out.plans : [];
    return { summary: `${items.length} plans.`, data: { items } };
  },
});

export const slugCheck = tool({
  name: "slug_check",
  title: "Check a project slug",
  description:
    "Whether a slug (a project's subdomain) is free to use for a new project, and why not.",
  tier: "read",
  input: {
    slug: z
      .string()
      .regex(/^[a-z][a-z0-9-]{2,31}$/)
      .describe("3 to 32 of a-z, 0-9, and -, starting with a letter."),
  },
  run: async ({ api }, { slug }) => {
    const out = await api.query("at.happyproto.server.checkSlug", { slug });
    return {
      summary: out.available
        ? `${slug} is free.`
        : `${slug} isn't available${out.reason ? `: ${String(out.reason)}` : ""}.`,
      data: { available: out.available === true, reason: out.reason ?? null },
    };
  },
});

export const projectsList = tool({
  name: "projects_list",
  title: "Projects",
  description:
    "The person's HappyProto projects, and those whose team they're on: each one's slug, URL, plan, state, HappyView release, role, and any change in progress. A project is a managed HappyView instance.",
  tier: "read",
  input: {},
  run: async ({ api }) => {
    const items = await instances(api);
    return {
      summary: items.length
        ? `${items.length} projects: ${items.map(describeProject).join("; ")}.`
        : "No projects.",
      data: { items },
    };
  },
});

export const projectGet = tool({
  name: "project_get",
  title: "Project",
  description:
    "One project's details: plan, state, release and any newer release, domains, and the change in progress.",
  tier: "read",
  input: { project: projectRef },
  run: async ({ api }, { project }) => {
    const { id } = await findProject(api, project);
    const out = await api.query("at.happyproto.server.getInstance", { id });
    const instance = asObject(out.instance);
    return { summary: `Project ${String(instance.slug ?? project)}.`, data: { project: instance } };
  },
});
