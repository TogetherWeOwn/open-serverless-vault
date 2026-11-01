// SPDX-License-Identifier: AGPL-3.0-or-later
// First-start dev secret generator for the evaluation profile (m1-spec card 12).
// Writes KEY=VALUE lines to the given path (mode 0600) and prints the admin
// setup token in grouped display form to stdout. Formats match
// apps/server/.dev.vars.example: <kid>.<key> roots (kid 8 hex chars, key 32
// random bytes base64url) and a 20-character Crockford base32 setup token.
// Synthetic local-dev values only; never real secrets.
import { randomBytes, randomInt } from "node:crypto";
import { writeFileSync } from "node:fs";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function root() {
  const kid = randomBytes(4).toString("hex");
  const key = randomBytes(32).toString("base64url");
  return `${kid}.${key}`;
}

function setupToken() {
  let token = "";
  for (let i = 0; i < 20; i++) token += CROCKFORD[randomInt(CROCKFORD.length)];
  return token;
}

const target = process.argv[2];
if (!target) {
  console.error("usage: gen-secrets.mjs <output-env-file>");
  process.exit(1);
}

const token = setupToken();
const lines = [
  `JWT_KEY_WRAP=${root()}`,
  `AUTH_KEK=${root()}`,
  `PRELOGIN_KEY=${root()}`,
  `ADMIN_SETUP_TOKEN=${token}`,
];
writeFileSync(target, `${lines.join("\n")}\n`, { mode: 0o600 });
console.log(token.match(/.{1,4}/g).join("-"));
