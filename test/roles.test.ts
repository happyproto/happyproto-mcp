import { HAPPYVIEW_TOOLS } from "@happyview/mcp";
import { describe, expect, it } from "vitest";
import { roleFor } from "../src/roles.ts";
import type { TicketRole } from "../src/tickets.ts";

/**
 * The permissions each HappyView admin route the tools call checks, from
 * HappyView's beta source (src/admin and the jetstream source's admin
 * routes). Permissions a handler only checks for an optional extra, such as
 * starting a backfill after saving a lexicon, are left out; ones it checks
 * for an argument the tool can send, such as deleting a lexicon's records,
 * are in.
 */
const ROUTES: Record<string, string[]> = {
  dead_letters_list: ["dead-letters:read"],
  dead_letter_get: ["dead-letters:read"],
  dead_letter_retry: ["dead-letters:manage"],
  dead_letters_retry_all: ["dead-letters:read", "dead-letters:manage"],
  dead_letter_dismiss: ["dead-letters:read", "dead-letters:manage"],
  jobs_list: ["jobs:read", "backfill:read"],
  job_get: ["jobs:read"],
  job_logs: ["jobs:read"],
  backfill_get: ["backfill:read"],
  backfill_start: ["backfill:create"],
  job_control: ["jobs:manage", "backfill:create"],
  instance_overview: ["stats:read", "backfill:read", "dead-letters:read"],
  instance_project_get: ["project:deploy"],
  settings_list: ["settings:manage"],
  metrics_get: ["metrics:read"],
  events_list: ["events:read"],
  labelers_list: ["labelers:read"],
  spaces_list: ["spaces:read"],
  space_get: ["spaces:read"],
  script_variables_list: ["script-variables:read"],
  events_purge: ["events:read", "events:purge"],
  plugins_list: ["plugins:read"],
  plugins_available: ["plugins:read"],
  plugin_install: ["plugins:create"],
  plugin_reload: ["plugins:read", "plugins:create"],
  plugin_remove: ["plugins:delete"],
  scripts_list: ["scripts:read"],
  script_get: ["scripts:read"],
  script_put: ["scripts:read", "scripts:manage"],
  script_languages: ["scripts:read"],
  script_delete: ["scripts:manage"],
  records_list: ["records:read"],
  record_delete: ["records:delete"],
  collection_delete: [
    "lexicons:read",
    "records:read",
    "records:delete-collection",
    "records:delete",
  ],
  lexicons_list: ["lexicons:read", "records:read"],
  lexicon_get: ["lexicons:read", "records:read"],
  network_lexicons_list: ["lexicons:read"],
  lexicon_put: ["lexicons:read", "lexicons:create"],
  network_lexicon_add: ["lexicons:create"],
  lexicon_delete: [
    "lexicons:read",
    "records:read",
    "lexicons:delete",
    "records:delete-collection",
    "records:delete",
  ],
  network_lexicon_remove: ["lexicons:delete", "records:delete-collection", "records:delete"],
};

/** HappyView's role tickets (TicketRole::permissions): member reads, deployer adds these. */
const DEPLOYER_ADDS = [
  "lexicons:create",
  "lexicons:delete",
  "lexicons:publish",
  "scripts:manage",
  "script-variables:create",
  "script-variables:delete",
  "backfill:create",
  "labelers:create",
  "labelers:delete",
  "plugins:create",
  "plugins:delete",
];

function holds(role: TicketRole, permission: string): boolean {
  if (role === "admin") return true;
  if (permission.endsWith(":read")) return true;
  return role === "deployer" && DEPLOYER_ADDS.includes(permission);
}

describe("ticket roles", () => {
  it("knows the routes of every HappyView tool", () => {
    expect(Object.keys(ROUTES).sort()).toEqual(HAPPYVIEW_TOOLS.map((t) => t.name).sort());
  });

  for (const tool of HAPPYVIEW_TOOLS) {
    it(`asks for a ticket that covers ${tool.name}`, () => {
      const role = roleFor(tool);
      const missing = (ROUTES[tool.name] ?? []).filter((p) => !holds(role, p));
      expect(missing, `${tool.name} with a ${role} ticket`).toEqual([]);
    });
  }

  it("asks for no more than a tool's tier unless its routes need it", () => {
    const raised = HAPPYVIEW_TOOLS.filter(
      (t) => roleFor(t) !== { read: "member", write: "deployer", destructive: "admin" }[t.tier],
    ).map((t) => t.name);
    expect(raised.sort()).toEqual(
      ["dead_letter_retry", "instance_project_get", "job_control", "settings_list"].sort(),
    );
  });
});
