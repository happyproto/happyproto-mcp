# HappyProto MCP

An [MCP](https://modelcontextprotocol.io) server for a HappyProto account. It lets an agent read the account, its organizations, plans, and projects, and each project's usage, metrics, logs, and changes. When you allow it, the agent can also start, stop, upgrade, re-plan, create, and delete projects.

Every project is a managed HappyView instance, so the server also offers all of [`@happyview/mcp`](../happyview-mcp)'s tools, each taking a `project`. Those reach the instance with short-lived management tickets from HappyProto, so there are no per-instance API keys to make or keep.

## Sign in

```sh
happyproto-mcp login alice.example.com
```

This opens your browser to sign in with your atproto account, the same way the dashboard does. The session goes in the OS keychain, or in a file only you can read when there's no keychain (`HAPPYPROTO_CREDENTIAL_STORE=file` forces the file). Signing in also makes a ticket key, which HappyProto pins to the session: management tickets only ever bind to it.

`happyproto-mcp status` says who's signed in, and `happyproto-mcp logout` forgets the session.

## Use it

```sh
claude mcp add happyproto -- npx -y @happyproto/mcp
```

By default the server only reads. `--allow-writes` adds starting a project, retrying a failed change, and the HappyView writes. `--allow-destructive` adds stopping, upgrading, re-planning, creating, and deleting projects, and the HappyView destructive tools. Every destructive tool asks the person first, through the MCP client when it can ask, or with a preview and a one-use confirm token when it can't. `--audit-log <path>` appends one JSON line per write or destructive call.

The server never pays for anything. When a new project needs a card, `project_create` answers a Checkout link for the person to open. Accepting terms happens only in the dashboard.

## Settings

| Variable | Meaning |
|----------|---------|
| `HAPPYPROTO_API_URL` | HappyProto's API. Defaults to `https://api.happyproto.at`. |
| `HAPPYPROTO_CLIENT_KEY` | This server's API client on HappyProto's HappyView. |
| `HAPPYPROTO_OAUTH_CLIENT_ID` | Its OAuth client id. |
| `HAPPYPROTO_OAUTH_REDIRECT` | `loopback` (the default), or a relay page's URL. |
| `HAPPYPROTO_OAUTH_CLIENT_AUTH` | `assertion` (the default), or `none` for a public client. |
| `HAPPYPROTO_CREDENTIAL_STORE` | `auto` (the default), `keychain`, or `file`. |

## Develop

```sh
npm install
npm run check
```

The tests run against fakes. `test/integration.test.ts` also runs the HappyView tools through real management tickets, against a local instance that trusts a test issuer:

```sh
export HPMCP_DATA=/path/to/the/instance/data
export HPMCP_TICKET_JWKS=$(node test/stack/issuer.ts)
docker compose -f ../happyview-mcp/test/stack/compose.yml -f test/stack/tickets.yml up -d
HPMCP_URL=http://127.0.0.1:5351 HPMCP_ISSUER=$HPMCP_DATA/issuer.json npm test
```
