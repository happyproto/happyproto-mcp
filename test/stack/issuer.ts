// Makes a test ticket issuer key for the local HappyView: the private JWK goes in
// $HPMCP_DATA/issuer.json (mode 0600), the public key set is printed for
// MANAGEMENT_TICKET_JWKS.
import { webcrypto } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.env.HPMCP_DATA;
if (!dir) throw new Error("set HPMCP_DATA");
const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
  "sign",
]);
const { kty, crv, x, y, d } = await webcrypto.subtle.exportKey("jwk", pair.privateKey);
writeFileSync(join(dir, "issuer.json"), JSON.stringify({ kid: "hpmcp-test", kty, crv, x, y, d }), {
  mode: 0o600,
});
process.stdout.write(JSON.stringify({ keys: [{ kid: "hpmcp-test", kty, crv, x, y }] }));
