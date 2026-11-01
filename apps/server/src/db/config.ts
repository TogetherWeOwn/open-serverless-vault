// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Startup-config override reads (`config_overrides`, A1 login config section).
 *
 * One statement, one table: the full override map for the config loader in a
 * single `SELECT`. Keys are Worker-var names (`DOMAIN`, `SIGNUPS_ALLOWED`,
 * ...); unknown keys are ignored by the loader, never applied. Callers pass
 * explicit handles; nothing here clock-reads.
 */

interface ConfigOverrideRow {
  key: string;
  value: string;
}

/**
 * Read every config override row. Returns an empty map when the table holds
 * none — and when the table is absent at all (a store without the table is
 * effective-config-identical to an empty one). Any other failure throws: the
 * caller fails closed rather than serving a half-loaded config.
 */
export async function readConfigOverrides(database: D1Database): Promise<Map<string, string>> {
  let result: D1Result<ConfigOverrideRow>;
  try {
    result = await database
      .prepare("SELECT key, value FROM config_overrides;")
      .all<ConfigOverrideRow>();
  } catch (err) {
    if (err instanceof Error && /no such table/i.test(err.message)) {
      console.warn("config: config_overrides table is absent; serving Worker-vars-only config");
      return new Map();
    }
    throw err;
  }
  const overrides = new Map<string, string>();
  for (const row of result.results ?? []) overrides.set(row.key, row.value);
  return overrides;
}
