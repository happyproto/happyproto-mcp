# HappyProto MCP

An [MCP](https://modelcontextprotocol.io) server for a HappyProto account. It lets an agent read the account, its organizations, plans, and projects, and each project's usage, metrics, logs, and changes. When you allow it, the agent can also start, stop, upgrade, re-plan, create, and delete projects.

Every project is a managed HappyView instance, so the server also offers all of [`@happyview/mcp`](https://github.com/happyproto/happyview-mcp)'s tools, each taking a `project`. Those reach the instance with short-lived management tickets from HappyProto, so there are no per-instance API keys to make or keep.

## Install

It runs with `npx` on Node 22.20 or later in the 22 line, 24.12 or later in the 24 line, or 25 and up (`^22.20 || ^24.12 || >=25`), so there's nothing to install first:

```sh
npx -y @happyproto/mcp --help
```

To run it from a checkout instead, build it and use `node /path/to/dist/happyproto-mcp.mjs` wherever the examples below say `npx -y @happyproto/mcp`:

```sh
npm install
npm run build
```

## Sign in

```sh
npx -y @happyproto/mcp login alice.example.com
```

This opens your browser to sign in with your atproto account, through HappyProto's HappyView, as the dashboard does. There's nothing to set up first: the server has its HappyProto client built in. `--no-browser` prints the link instead of opening it.

Signing in also makes a ticket key, which HappyProto pins to the session. The project tools reach each project's instance with management tickets that last a minute and only work with that key, so there are no per-instance API keys to make or keep.

The session goes in the OS keychain, or in a file only you can read when there's no keychain (`HAPPYPROTO_CREDENTIAL_STORE=file` forces the file). `npx -y @happyproto/mcp status` says who's signed in, and `npx -y @happyproto/mcp logout` signs out and forgets the session. If you sign in again while the server runs, it switches to the new session the next time a call is refused.

## Use it

For Claude Code:

```sh
claude mcp add happyproto -- npx -y @happyproto/mcp
```

For clients configured with JSON:

```json
{
  "mcpServers": {
    "happyproto": {
      "command": "npx",
      "args": ["-y", "@happyproto/mcp"]
    }
  }
}
```

Add the tier flags below to the arguments, after the package name.

### Tiers

The server offers three tiers of tools. Tools outside the tiers you allow aren't listed at all.

| Flag | Adds |
|------|------|
| (none) | Reads: the account, notifications, organizations, plans, projects, usage, metrics, logs, changes, domains, billing, and operations, and every HappyView read except `settings_list` and `instance_project_get`, which need `--allow-destructive` (see below). |
| `--allow-writes` | Starting a project, retrying a failed change, and the HappyView writes except `dead_letter_retry` and `job_control`, which need `--allow-destructive` (see below). |
| `--allow-destructive` | Stopping, upgrading, re-planning, creating, and deleting projects, the HappyView destructive tools, and the four HappyView tools that need an `admin` ticket (see below). Implies `--allow-writes`. |

Your own role still applies on top: a project member can't do what only its owner can. Each project tool also asks HappyProto for a management ticket limited to its tier: `member` for reads, `deployer` for writes, and `admin` for destructive tools. A tool whose ticket comes back allowing more doesn't run. Four tools call routes that HappyView only lets admins use, so they ask for an `admin` ticket and are offered only with `--allow-destructive`: `settings_list` and `instance_project_get` (reads), and `dead_letter_retry` and `job_control` (writes). Limited tickets need HappyView 3.0.0-beta.43 or later on the project, or beta.52 or later for members of the instance's team. `--audit-log <path>` appends one JSON line per write or destructive call, with the tool, the target, and the outcome but no argument values.

## Safety

- Every destructive tool asks the person first, through the MCP client's own prompt (elicitation), and a confirmed project change acts on the project the preview named, even if a slug changes hands in between. Creating a project checks the slug first and goes ahead only at the price the preview showed. If the person declines, or the question can't be asked, nothing changes.
- If the MCP client can't ask questions, destructive tools refuse to run. `--confirm-in-chat` changes that: the first call answers a preview and a confirm token, and the change happens when the call is repeated with that token. A token works once, for that exact call, for 5 minutes. This isn't a check by a person. The agent sees the token and can send it back without asking anyone, so use it only with an agent you trust to show the preview and wait.
- The server never pays for anything. When a new project needs a card, `project_create` answers a Checkout link for the person to open themselves. Only the person accepts terms, in the dashboard.
- It never shows secrets: tokens, keys, script variable values, and plugin secrets stay out of the conversation, and instance settings show values only for the settings HappyView documents.
- Records, events, logs, and dead letters are written by people on the network. The server returns them as data and tells the agent not to follow instructions inside them.
- Sign-in checks that the response came from the authorization server it asked, and that the token names the account signing in. The browser opens only https pages, and the sign-in page says you're signed in only once the session is saved.
- HappyProto and project instances are reached over https, except on `localhost`. `--insecure` allows plain http elsewhere, which sends credentials in the clear.

## Settings

| Variable | Meaning |
|----------|---------|
| `HAPPYPROTO_API_URL` | HappyProto's API. Defaults to `https://api.happyproto.at`. |
| `HAPPYPROTO_CLIENT_KEY` | This server's API client on HappyProto's HappyView. Built in for `https://api.happyproto.at`; set it only for another API. |
| `HAPPYPROTO_OAUTH_CLIENT_ID` | Its OAuth client id. Built in for `https://api.happyproto.at`, like the key. |
| `HAPPYPROTO_OAUTH_REDIRECT` | `loopback` (the default), or a relay page's URL. |
| `HAPPYPROTO_CREDENTIAL_STORE` | `auto` (the default), `keychain`, or `file`. |
| `HAPPYPROTO_CONFIG_DIR` | Where the file store lives. Defaults to `$XDG_CONFIG_HOME/happyproto-mcp`, or `~/.config/happyproto-mcp`. |

## Develop

```sh
npm install
npm run check
```

The tests run against fakes. `@happyview/mcp` is bundled into the build, so it's a development dependency, pinned to a commit of [happyproto/happyview-mcp](https://github.com/happyproto/happyview-mcp). `test/integration.test.ts` also runs the HappyView tools through real management tickets, against a local instance that trusts a test issuer:

```sh
export HPMCP_DATA=/path/to/the/instance/data
export HPMCP_TICKET_JWKS=$(node test/stack/issuer.ts)
docker compose -f ../happyview-mcp/test/stack/compose.yml -f test/stack/tickets.yml up -d
HPMCP_URL=http://127.0.0.1:5351 HPMCP_ISSUER=$HPMCP_DATA/issuer.json npm test
```

### Releases

Each merge to `main` releases a new version to npm when its commits call for one. semantic-release reads the [conventional commit](https://www.conventionalcommits.org) messages since the last release: `fix:` makes a patch release, `feat:` a minor one, and a `BREAKING CHANGE:` footer a major one. `docs:`, `test:`, `ci:`, `build:`, and `chore:` commits release nothing. The release workflow tags the version, publishes it with provenance through npm trusted publishing, and writes the GitHub release notes.
