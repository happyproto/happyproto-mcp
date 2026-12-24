import { AdminError } from "@happyview/mcp";
import { z } from "zod";
import type { HappyProtoApi } from "../api.ts";
import {
  asObject,
  describeProject,
  findProject,
  idempotencyKey,
  projectRef,
  tool,
} from "./common.ts";

const window = z.enum(["1h", "24h", "7d", "30d"]).default("24h").describe("How far back to look.");

export const projectUsage = tool({
  name: "project_usage",
  title: "Usage",
  description:
    "Records delivered this billing period, by day and against the plan's allowance, with any overage. Name a project for its usage, or leave it out for the whole account's. Display only: reading it bills nothing.",
  tier: "read",
  input: { project: projectRef.optional() },
  run: async ({ api }, { project }) => {
    if (!project) {
      const usage = await api.query("at.happyproto.server.getAccountRecordsUsage");
      return { summary: "Records usage across the account this billing period.", data: { usage } };
    }
    const { id, slug } = await findProject(api, project);
    const usage = await api.query("at.happyproto.server.getRecordsUsage", { id });
    return { summary: `Records usage for ${slug} this billing period.`, data: { usage } };
  },
});

export const projectMetrics = tool({
  name: "project_metrics",
  title: "Project metrics",
  description:
    "A project's metrics as HappyProto keeps them. scripts: calls, errors, and durations per script, or one script's series with trigger. ingest: records ingested per collection.",
  tier: "read",
  input: {
    project: projectRef,
    kind: z.enum(["scripts", "ingest"]),
    window,
    trigger: z.string().optional().describe("For kind=scripts, one script's trigger id."),
  },
  run: async ({ api }, { project, kind, window, trigger }) => {
    const { id, slug } = await findProject(api, project);
    const metrics =
      kind === "scripts"
        ? await api.query("at.happyproto.server.getScriptMetrics", { id, window, trigger })
        : await api.query("at.happyproto.server.getIngestMetrics", { id, window });
    return { summary: `${kind} metrics for ${slug} over ${window}.`, data: { metrics } };
  },
});

export const projectLogs = tool({
  name: "project_logs",
  title: "Project logs",
  description:
    "A project's HappyView output as the host keeps it, newest first by default, redacted by HappyProto. Narrow by time or to one change's logs.",
  tier: "read",
  untrusted: true,
  input: {
    project: projectRef,
    since: z.string().optional().describe("An RFC 3339 time."),
    until: z.string().optional().describe("An RFC 3339 time."),
    change: z
      .string()
      .optional()
      .describe("A change id from project_changes_list, for its logs only."),
    direction: z.enum(["backward", "forward"]).default("backward"),
    limit: z.number().int().min(1).max(500).default(100),
    cursor: z.string().optional(),
  },
  run: async ({ api }, { project, since, until, change, direction, limit, cursor }) => {
    const { id, slug } = await findProject(api, project);
    const out = await api.query("at.happyproto.server.getLogs", {
      id,
      since,
      until,
      deploymentId: change,
      direction,
      limit,
      cursor,
    });
    const lines = Array.isArray(out.lines) ? out.lines : [];
    return {
      summary: `${lines.length} log lines from ${slug}${out.more ? ", with more" : ""}.`,
      data: {
        lines,
        cursor: out.cursor ?? null,
        more: out.more === true,
        window: out.window ?? null,
      },
    };
  },
});

export const projectChangesList = tool({
  name: "project_changes_list",
  title: "Project changes",
  description:
    "A project's changes, newest first: creates, plan changes, upgrades, stops, starts, and their outcome and errors.",
  tier: "read",
  input: {
    project: projectRef,
    limit: z.number().int().min(1).max(100).default(25),
    cursor: z.string().optional(),
  },
  run: async ({ api }, { project, limit, cursor }) => {
    const { id, slug } = await findProject(api, project);
    const out = await api.query("at.happyproto.server.listDeployments", { id, limit, cursor });
    const items = Array.isArray(out.deployments) ? out.deployments : [];
    return {
      summary: `${items.length} changes to ${slug}.`,
      data: { items, cursor: out.cursor ?? null },
    };
  },
});

export const projectChangeGet = tool({
  name: "project_change_get",
  title: "Project change",
  description: "One change to a project, with its steps and any error.",
  tier: "read",
  input: {
    project: projectRef,
    change: z.string().describe("The change id, from project_changes_list."),
  },
  run: async ({ api }, { project, change }) => {
    const { id } = await findProject(api, project);
    const out = await api.query("at.happyproto.server.getDeployment", { id, deploymentId: change });
    return { summary: `Change ${change}.`, data: { change: asObject(out.deployment) } };
  },
});

export const projectDomainsList = tool({
  name: "project_domains_list",
  title: "Project domains",
  description:
    "A project's domains: its platform domain, custom domains and their verification, and the primary one.",
  tier: "read",
  input: { project: projectRef },
  run: async ({ api }, { project }) => {
    const { id, slug } = await findProject(api, project);
    const out = await api.query("at.happyproto.server.listDomains", { instanceId: id });
    return { summary: `Domains of ${slug}.`, data: out };
  },
});

export const billingGet = tool({
  name: "billing_get",
  title: "Billing",
  description:
    "Billing for a project (its overage setting, cap, and spend this period) or for an organization (its projects' billing). Give one of project or organization.",
  tier: "read",
  input: {
    project: projectRef.optional(),
    organization: z.string().startsWith("did:").optional().describe("An organization's DID."),
  },
  run: async ({ api }, { project, organization }) => {
    if (organization) {
      const out = await api.query("at.happyproto.group.getBilling", { did: organization });
      return { summary: "The organization's billing.", data: out };
    }
    if (!project)
      throw new AdminError(
        "InvalidRequest",
        "Give a project or an organization.",
        undefined,
        false,
      );
    const { id, slug } = await findProject(api, project);
    const overage = await api.query("at.happyproto.billing.getProjectOverage", { id });
    return { summary: `Overage billing for ${slug}.`, data: { overage } };
  },
});

export const operationGet = tool({
  name: "operation_get",
  title: "Operation",
  description:
    "How a project operation is going: a create, start, stop, retry, upgrade, or plan change. Their tools answer an operation id.",
  tier: "read",
  input: { operation: z.string().describe("The operation id (jobId) a project tool answered.") },
  run: async ({ api }, { operation }) => {
    const out = await api.query("at.happyproto.server.getJob", { id: operation });
    const job = asObject(out.job);
    return {
      summary: `Operation ${operation} is ${String(job.status ?? "unknown")}${job.error ? `: ${String(job.error)}` : ""}.`,
      data: { operation: job },
    };
  },
});

const started = (what: string, out: Record<string, unknown>) => ({
  summary: `${what}. Follow it with operation_get${typeof out.jobId === "string" ? ` (${out.jobId})` : ""}.`,
  data: out,
});

export const projectStart = tool({
  name: "project_start",
  title: "Start a project",
  description: "Starts a stopped project. Answers an operation to follow.",
  tier: "write",
  input: { project: projectRef },
  run: async ({ api }, { project }) => {
    const p = await findProject(api, project);
    const out = await api.procedure("at.happyproto.server.startInstance", {
      id: p.id,
      idempotencyKey: idempotencyKey(),
    });
    return started(`Starting ${p.slug}`, out);
  },
});

export const projectRetry = tool({
  name: "project_retry",
  title: "Retry a failed change",
  description: "Runs a project's failed change again. Answers an operation to follow.",
  tier: "write",
  input: { project: projectRef },
  run: async ({ api }, { project }) => {
    const p = await findProject(api, project);
    const out = await api.procedure("at.happyproto.server.retryInstance", {
      id: p.id,
      idempotencyKey: idempotencyKey(),
    });
    return started(`Retrying ${p.slug}'s change`, out);
  },
});

export const projectStop = tool({
  name: "project_stop",
  title: "Stop a project",
  description: "Stops a project. Its AppView goes offline until it's started again.",
  tier: "destructive",
  input: { project: projectRef },
  preview: async ({ api }, { project }) => {
    const p = await findProject(api, project);
    return {
      text: `Stops ${describeProject(p)}. Its AppView goes offline until it's started again.`,
      pin: p.id,
    };
  },
  run: async ({ api, pin }) => {
    const out = await api.procedure("at.happyproto.server.stopInstance", {
      id: pin as string,
      idempotencyKey: idempotencyKey(),
    });
    return started("Stopping the project", out);
  },
});

export const projectUpgrade = tool({
  name: "project_upgrade",
  title: "Upgrade a project",
  description:
    "Moves a project to another HappyView release. It's offline for about 30 seconds while it restarts.",
  tier: "destructive",
  input: {
    project: projectRef,
    version: z
      .string()
      .describe("The HappyView release, such as the availableVersion project_get shows."),
  },
  preview: async ({ api }, { project, version }) => {
    const p = await findProject(api, project);
    return {
      text: `Moves ${describeProject(p)} to HappyView ${version}. It's offline for about 30 seconds while it restarts.`,
      pin: p.id,
    };
  },
  run: async ({ api, pin }, { version }) => {
    const out = await api.procedure("at.happyproto.server.upgradeInstance", {
      id: pin as string,
      version,
      idempotencyKey: idempotencyKey(),
    });
    return started(`Upgrading the project to ${version}`, out);
  },
});

interface Plan {
  id: string;
  name?: string;
  priceCents?: number;
  currency?: string;
}

async function planOf(api: HappyProtoApi, id: string): Promise<Plan> {
  const plans = await api.query<{ plans?: Plan[] }>("at.happyproto.server.listPlans");
  const plan = plans.plans?.find((x) => x.id === id);
  if (!plan)
    throw new AdminError("NotFound", `There's no plan ${id}. plans_list shows them.`, 404, false);
  return plan;
}

const price = (p: Plan | undefined) =>
  p?.priceCents === undefined
    ? "price unknown"
    : `${(p.priceCents / 100).toFixed(2)} ${(p.currency ?? "usd").toUpperCase()} a month`;

export const projectPlanChange = tool({
  name: "project_plan_change",
  title: "Change a project's plan",
  description:
    "Moves a project to another plan, which changes what's billed. A downgrade of a paid-up project waits for the end of its billing period. Asking for the plan it already has cancels a pending downgrade.",
  tier: "destructive",
  input: { project: projectRef, plan: z.string().describe("The plan id, from plans_list.") },
  preview: async ({ api }, { project, plan }) => {
    const [p, plans] = await Promise.all([
      findProject(api, project),
      api.query<{ plans?: Plan[] }>("at.happyproto.server.listPlans"),
    ]);
    const from = plans.plans?.find((x) => x.id === p.plan);
    const to = plans.plans?.find((x) => x.id === plan);
    return {
      text: `Moves ${describeProject(p)} from ${from?.name ?? p.plan} (${price(from)}) to ${to?.name ?? plan} (${price(to)}). This changes what's billed.`,
      pin: p.id,
    };
  },
  run: async ({ api, pin }, { plan }) => {
    const out = await api.procedure("at.happyproto.server.updateInstance", {
      id: pin as string,
      plan,
      idempotencyKey: idempotencyKey(),
    });
    if (out.cancelled) return { summary: "Cancelled the pending downgrade.", data: out };
    if (out.pendingPlan) {
      return {
        summary: `The move to ${String(out.pendingPlan)} happens at the end of the billing period.`,
        data: out,
      };
    }
    return started(`Moving the project to ${plan}`, out);
  },
});

export const projectDelete = tool({
  name: "project_delete",
  title: "Delete a project",
  description:
    "Deletes a project. It goes offline now, and its data is removed for good after a 7-day grace period.",
  tier: "destructive",
  input: { project: projectRef },
  preview: async ({ api }, { project }) => {
    const p = await findProject(api, project);
    return {
      text: `Deletes ${describeProject(p)}. It goes offline now, and its data is removed for good after 7 days.`,
      pin: p.id,
    };
  },
  run: async ({ api, pin }) => {
    const out = await api.procedure("at.happyproto.server.deleteInstance", {
      id: pin as string,
      idempotencyKey: idempotencyKey(),
    });
    return started("Deleting the project", out);
  },
});

export const projectCreate = tool({
  name: "project_create",
  title: "Create a project",
  description:
    "Creates a project on a plan. Plans are billed; when a project needs a card, this answers a Checkout URL for the person to open themselves. Terms are accepted only by the person, in the dashboard.",
  tier: "destructive",
  input: {
    slug: z
      .string()
      .regex(/^[a-z][a-z0-9-]{2,31}$/)
      .describe("The subdomain: 3 to 32 of a-z, 0-9, and -, starting with a letter."),
    plan: z.string().describe("The plan id, from plans_list."),
    organization: z
      .string()
      .startsWith("did:")
      .optional()
      .describe("The organization to create it in. Without one, it's the person's own."),
    with_card: z
      .boolean()
      .default(true)
      .describe("Per-project billing: false asks for the account's one card-free trial."),
  },
  preview: async ({ api }, { slug, plan, organization, with_card }) => {
    const free = await api.query("at.happyproto.server.checkSlug", { slug });
    if (free.available !== true)
      throw new AdminError(
        "SlugUnavailable",
        `${slug} isn't available${typeof free.reason === "string" ? `: ${free.reason}` : ""}.`,
        undefined,
        false,
      );
    const to = await planOf(api, plan);
    return {
      text: `Creates project ${slug} on ${to.name ?? plan} (${price(to)})${organization ? ` in organization ${organization}` : ""}${with_card ? "" : ", as the account's card-free trial"}.`,
      pin: price(to),
    };
  },
  run: async ({ api, pin }, { slug, plan, organization, with_card }) => {
    if (price(await planOf(api, plan)) !== pin)
      throw new AdminError(
        "Conflict",
        "The plan's price changed since the preview. Call again without confirm to review it.",
        undefined,
        false,
      );
    const out = await api.procedure("at.happyproto.server.createInstance", {
      slug,
      plan,
      withCard: with_card,
      ...(organization ? { group: organization } : {}),
      idempotencyKey: idempotencyKey(),
    });
    const checkout = asObject(out.checkout);
    if (typeof checkout.url === "string") {
      return {
        summary: `The project waits on payment. Give the person this Checkout link to open themselves: ${checkout.url}`,
        data: out,
      };
    }
    return started(`Creating ${slug}`, out);
  },
});
