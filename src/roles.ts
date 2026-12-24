import type { Tier, Tool } from "@happyview/mcp";
import type { TicketRole } from "./tickets.ts";

export const ROLE_RANK: Record<TicketRole, number> = { member: 0, deployer: 1, admin: 2 };

/** The most a ticket may do for a tool of each tier. */
export const ROLE_FOR_TIER = {
  read: "member",
  write: "deployer",
  destructive: "admin",
} as const satisfies Record<Tier, TicketRole>;

/** The tier whose flag allows tickets of each role. */
export const TIER_FOR_ROLE = {
  member: "read",
  deployer: "write",
  admin: "destructive",
} as const satisfies Record<TicketRole, Tier>;

/**
 * HappyView tools whose routes need more than their tier's role, by the
 * permissions HappyView checks: the least role that covers them.
 */
export const NEEDS_MORE: Readonly<Record<string, TicketRole>> = {
  instance_project_get: "admin",
  settings_list: "admin",
  dead_letter_retry: "admin",
  job_control: "admin",
};

/** The role of the ticket a tool asks for: its tier's, or more where its routes need it. */
export function roleFor(tool: Pick<Tool, "name" | "tier">): TicketRole {
  const tier = ROLE_FOR_TIER[tool.tier];
  const needed = NEEDS_MORE[tool.name];
  return needed && ROLE_RANK[needed] > ROLE_RANK[tier] ? needed : tier;
}
