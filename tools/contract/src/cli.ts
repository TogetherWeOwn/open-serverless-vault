// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Usage (from the repo root, `pnpm contract <command>`):
 *   check --target osv|oracle [--out DIR]   replay the cases and run their checks
 *   diff [--out DIR]                        differential run, OSV against the oracle
 *     --start                               start local OSV Workers first, stop them after
 *   seed [--target oracle|osv] [--profile P] register the synthetic accounts and log in, on
 *                                           every profile with sign-ups open (default: all)
 *   wait --target osv|oracle                wait until every profile answers
 *   list                                    print the cases
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { waitFor } from "./http.ts";
import { startOsv } from "./osv.ts";
import { baseUrl, PROFILE_NAMES, PROFILES, type ProfileName, type Target } from "./profiles.ts";
import { loadRegistry } from "./registry.ts";
import { checkReport, diffReport } from "./report.ts";
import { type CheckResult, checkTarget, differential, unusedDeviations } from "./run.ts";
import { login, SYNTHETIC_USERS, seedUser } from "./seed.ts";

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    target: { type: "string", default: "osv" },
    out: { type: "string" },
    profile: { type: "string", default: "all" },
    start: { type: "boolean", default: false },
  },
});

function target(): Target {
  if (values.target !== "osv" && values.target !== "oracle") {
    throw new Error(`--target must be osv or oracle, got ${values.target}`);
  }
  return values.target;
}

/** `--out`, resolved against the directory `pnpm contract` was run from. */
const outDir = values.out ? resolve(process.env.INIT_CWD ?? process.cwd(), values.out) : undefined;

function emit(name: string, markdown: string, data: unknown): void {
  process.stdout.write(`${markdown}\n`);
  if (!outDir) return;
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, `${name}.md`), `${markdown}\n`);
  writeFileSync(join(outDir, `${name}.json`), `${JSON.stringify(data, null, 2)}\n`);
}

/**
 * Profiles to seed. Registration is the only way in, so a profile with sign-ups closed
 * has no synthetic accounts; no case authenticates against it.
 */
function seedProfiles(): ProfileName[] {
  const open = PROFILE_NAMES.filter((p) => PROFILES[p].vars.SIGNUPS_ALLOWED === "true");
  if (values.profile === "all") return open;
  const p = values.profile as ProfileName;
  if (!open.includes(p)) throw new Error(`--profile must be all or one of: ${open.join(", ")}`);
  return [p];
}

/** Runs `fn` with local OSV Workers up when `--start` is given. */
async function withOsv<T>(fn: () => Promise<T>): Promise<T> {
  if (!values.start) return fn();
  const stop = await startOsv(outDir);
  try {
    return await fn();
  } finally {
    stop();
  }
}

async function main(): Promise<number> {
  const command = positionals[0];
  switch (command) {
    case "list": {
      for (const c of loadRegistry().cases) {
        process.stdout.write(
          `${c.id}\t${c.profile}\t${c.request.method} ${c.request.path}\t${c.title}\n`,
        );
      }
      return 0;
    }
    case "wait": {
      const t = target();
      for (const p of PROFILE_NAMES) await waitFor(`${baseUrl(t, p)}/alive`);
      process.stdout.write(`${t}: all ${PROFILE_NAMES.length} profiles are up\n`);
      return 0;
    }
    case "check": {
      const t = target();
      const reg = loadRegistry();
      const results = await withOsv(() => checkTarget(t, reg));
      emit(`check-${t}`, checkReport(t, results), results);
      const failed = new Set<CheckResult["outcome"]>(["fail", "pending-passed", "error"]);
      return results.some((r) => failed.has(r.outcome)) ? 1 : 0;
    }
    case "diff": {
      const reg = loadRegistry();
      const results = await withOsv(() => differential(reg));
      const unused = unusedDeviations(reg, results);
      emit("differential", diffReport(reg, results, unused), {
        results,
        unused,
        deviations: reg.deviations,
      });
      return results.some((r) => r.outcome === "unlisted" || r.outcome === "error") ? 1 : 0;
    }
    case "seed": {
      const t = target();
      for (const p of seedProfiles()) {
        const base = baseUrl(t, p);
        for (const user of SYNTHETIC_USERS) {
          const outcome = await seedUser(base, user);
          const token = await login(base, user.email);
          const ok = typeof token.access_token === "string";
          process.stdout.write(
            `${p}: ${user.email}: ${outcome}, login ${ok ? "ok" : "returned no access_token"}\n`,
          );
          if (!ok) return 1;
        }
      }
      return 0;
    }
    default:
      process.stderr.write(
        "usage: contract <check|diff|seed|wait|list> [--target osv|oracle] [--out DIR]\n",
      );
      return 2;
  }
}

main().then(
  (code) => process.exit(code),
  (err: unknown) => {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(2);
  },
);
