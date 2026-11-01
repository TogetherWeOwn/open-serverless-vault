// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `pnpm admin:recover` — re-arm first-run setup after the setup token burned
 * or was used (ADR-008 §8.6 "delete-after-seal", UX `admin-bootstrap-ux` §2).
 *
 * What it does, in order:
 *   1. Refuses to run under CI or without a TTY — the fresh token is printed
 *      to the deployer terminal only, and only there.
 *   2. Asks the operator to confirm the configured host (typed, not Enter).
 *   3. Generates a fresh 100-bit setup token (20 Crockford characters).
 *   4. Prints the grouped token once, to the terminal, with the §2 copy.
 *   5. Stores it as the `ADMIN_SETUP_TOKEN` Worker secret via stdin
 *      (`wrangler secret put` reads the value from stdin, never argv).
 *   6. Writes the recovering row to D1: `state = 'recovering'`,
 *      `setup_token_gen = <generation hash>`, counters cleared, sessions
 *      wiped (everyone signs out), plus a `recover_armed` audit row. The
 *      generation hash travels — never the token.
 *
 * Stub status: the interactive flow and command shapes land here; the Actions
 * button and full D8 verification complete on the deploy-tooling card (M1-14).
 * `--dry-run` prints the wrangler commands without running them.
 */

import { createInterface } from "node:readline";
import { createHash, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function generateToken(bytes) {
  let acc = 0;
  let bits = 0;
  let out = "";
  for (const byte of bytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < 20) {
      bits -= 5;
      out += CROCKFORD[(acc >>> bits) & 31];
    }
    if (out.length >= 20) break;
    acc &= (1 << bits) - 1;
  }
  if (out.length !== 20) throw new Error("short token");
  return out;
}

function generationHash(canonical) {
  return createHash("sha256")
    .update("admin-setup-gen:v1", "utf8")
    .update(Buffer.from([0]))
    .update(canonical, "utf8")
    .digest("hex");
}

function groupToken(canonical) {
  return [0, 4, 8, 12, 16].map((i) => canonical.slice(i, i + 4)).join("-");
}

function usage(exit = 0) {
  console.log(`usage: pnpm admin:recover [--db <name>] [--local|--remote] [--dry-run]

Re-arms admin setup: prints a fresh setup code, stores it as the
ADMIN_SETUP_TOKEN secret, and marks the install recovering in D1.

  --db <name>     D1 database binding name (default: DB)
  --local         run wrangler against local state (default: --remote)
  --remote        run wrangler against the deployed Worker
  --dry-run       print the wrangler commands without running them
  --help          this text

Refuses to run under CI or without an interactive terminal: the setup code
is shown on the deployer terminal only, and only there.`);
  process.exit(exit);
}

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) usage(0);
const dryRun = args.includes("--dry-run");
let db = "DB";
let remote = true;
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === "--db") db = args[++i] ?? db;
  if (args[i] === "--local") remote = false;
  if (args[i] === "--remote") remote = true;
}

// The token is terminal-only: CI output is logged and shareable, so generating
// or printing here would leak the code into build logs (canary-tested).
if (process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true") {
  console.error("admin:recover refuses to run under CI: the setup code is terminal-only.");
  process.exit(2);
}
if (!process.stdin.isTTY || !process.stdout.isTTY) {
  console.error("admin:recover needs an interactive terminal: the setup code is terminal-only.");
  process.exit(2);
}

const rl = createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise((resolve) => rl.question(q, resolve));

const host = (await ask("Configured host for this server (the address sign-in opens at): ")).trim();
if (!host) {
  console.error("No host given: nothing changed.");
  rl.close();
  process.exit(2);
}
const confirm = (
  await ask(
    `This replaces the admin passphrase for https://${host} and signs everyone out. Type the host again to confirm: `,
  )
).trim();
rl.close();
if (confirm !== host) {
  console.error("Hosts did not match: nothing changed.");
  process.exit(2);
}

const canonical = generateToken(randomBytes(13));
const gen = generationHash(canonical);
const nowUs = Date.now() * 1000;

console.log("");
console.log("Your new setup code (it works once — finish setup, then it is spent):");
console.log("");
console.log(`  ${groupToken(canonical)}`);
console.log("");
console.log(`Open https://${host}/admin/setup and enter the code above, then choose a new`);
console.log("passphrase. The code stops working after 5 wrong tries.");
console.log("Save the new passphrase in your password manager now.");
console.log("");

const where = remote ? "--remote" : "--local";
const secretArgs = ["secret", "put", "ADMIN_SETUP_TOKEN"];

if (dryRun) {
  console.log("[dry-run] would pipe the code to: wrangler " + secretArgs.join(" ") + " < stdin");
  console.log(`[dry-run] would read state: wrangler d1 execute ${db} ${where} --json --command "SELECT ..."`);
  console.log(`[dry-run] would write the re-arm row carrying generation ${gen} (recovering only if sealed)`);
  process.exit(0);
}

const secret = spawnSync("wrangler", secretArgs, {
  input: canonical,
  encoding: "utf8",
  stdio: ["pipe", "inherit", "inherit"],
});
if (secret.status !== 0) {
  console.error("Storing ADMIN_SETUP_TOKEN failed: D1 was not touched. Nothing changed.");
  process.exit(secret.status ?? 1);
}

// A never-sealed install must stay unsealed: the schema only allows
// `recovering` beside a stored verifier, and the next setup POST adopts the
// fresh generation by CAS anyway. A sealed install moves to `recovering`
// (signing everyone out) so sign-in stays paused until setup finishes.
const read = spawnSync(
  "wrangler",
  ["d1", "execute", db, where, "--json", "--command", "SELECT state FROM admin_state WHERE id = 1;"],
  { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
);
let state = "";
try {
  state = JSON.parse(read.stdout ?? "")?.[0]?.results?.[0]?.state ?? "";
} catch {
  state = "";
}
if (read.status !== 0 || (state !== "sealed" && state !== "unsealed")) {
  console.error(
    `Secret stored but the current state could not be read (${JSON.stringify(state)}): ` +
      "re-run this command (it prints a fresh code) and finish quickly.",
  );
  process.exit(read.status ?? 1);
}
const rearm =
  state === "sealed"
    ? `UPDATE admin_state SET state = 'recovering', setup_token_gen = '${gen}', ` +
      `setup_fail_count = 0, setup_burned = 0, setup_last_fail_at = NULL, updated_at = ${nowUs} WHERE id = 1; ` +
      `DELETE FROM admin_sessions;`
    : `UPDATE admin_state SET setup_token_gen = '${gen}', ` +
      `setup_fail_count = 0, setup_burned = 0, setup_last_fail_at = NULL, updated_at = ${nowUs} WHERE id = 1;`;
const audit =
  `INSERT INTO admin_audit (id, at, event, ip_prefix, detail) VALUES ` +
  `('${crypto.randomUUID()}', ${nowUs}, 'recover_armed', NULL, NULL);`;
const d1 = spawnSync("wrangler", ["d1", "execute", db, where, "--command", `${rearm} ${audit}`], {
  encoding: "utf8",
  stdio: "inherit",
});
if (d1.status !== 0) {
  console.error(
    "Secret stored but the D1 write failed: setup stays as it was. " +
      "Re-run this command (it prints a fresh code) and finish quickly.",
  );
  process.exit(d1.status ?? 1);
}
console.log("Recovery armed. Finish setup at the /admin/setup address above.");
