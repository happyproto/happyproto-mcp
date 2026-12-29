import { chmod, readFile, writeFile } from "node:fs/promises";
import { build } from "esbuild";

const { version } = JSON.parse(await readFile("package.json", "utf8"));
const source = await readFile("src/version.ts", "utf8");
const stamped = source.replace(
  /^export const VERSION = ".*";$/m,
  `export const VERSION = ${JSON.stringify(version)};`,
);
if (stamped !== source) await writeFile("src/version.ts", stamped);

await build({
  entryPoints: ["src/main.ts"],
  outfile: "dist/happyproto-mcp.mjs",
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
  banner: {
    js: "#!/usr/bin/env node\nimport { createRequire as __createRequire } from 'node:module';\nconst require = __createRequire(import.meta.url);",
  },
  external: ["@napi-rs/keyring"],
  legalComments: "none",
  logLevel: "warning",
});

await chmod("dist/happyproto-mcp.mjs", 0o755);
