// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The oracle is a test fixture only: the server never depends on it, no deploy path starts
 * it, and its ports stay on loopback.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));

function files(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".wrangler" || name === "dist") continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...files(path));
    else out.push(path);
  }
  return out;
}

describe("oracle isolation", () => {
  it("the server app never references the oracle or the contract tooling", () => {
    const hits = files(join(ROOT, "apps")).filter((f) => {
      // The /api/config server identity (`name: "Vaultwarden"`, upstream URL) is
      // specified R2 behaviour the baseline reports and clients pin on — a data
      // string, not a dependency — so it is scrubbed before matching.
      const scrubbed = readFileSync(f, "utf8")
        .replaceAll("https://github.com/dani-garcia/vaultwarden", "")
        .replaceAll('"Vaultwarden"', "");
      return /vaultwarden|oracle|tools\/contract|@osv\/contract/i.test(scrubbed);
    });
    expect(hits.map((f) => relative(ROOT, f))).toEqual([]);
  });

  it("only the differential workflow starts the oracle", () => {
    const dir = join(ROOT, ".github", "workflows");
    const workflows = readdirSync(dir).filter((f) => /\.ya?ml$/.test(f));
    const users = workflows.filter((f) => /oracle\//.test(readFileSync(join(dir, f), "utf8")));
    expect(users).toEqual(["differential.yml"]);
  });

  it("no workflow that uses the oracle can deploy", () => {
    const dir = join(ROOT, ".github", "workflows");
    for (const f of readdirSync(dir).filter((x) => /\.ya?ml$/.test(x))) {
      const text = readFileSync(join(dir, f), "utf8");
      if (!/oracle\//.test(text)) continue;
      expect(text, f).not.toMatch(
        /wrangler\s+deploy|deploy:cloudflare|CLOUDFLARE_API_TOKEN|environment:/,
      );
    }
  });

  it("every published oracle port is bound to 127.0.0.1 and the image is digest-pinned", () => {
    const compose = readFileSync(join(ROOT, "oracle", "compose.yaml"), "utf8");
    const ports = [...compose.matchAll(/^\s+- "([^"]+:80)"$/gm)].map((m) => m[1]);
    expect(ports.length).toBeGreaterThan(0);
    for (const p of ports) expect(p).toMatch(/^127\.0\.0\.1:/);
    const images = [...compose.matchAll(/^\s+image:\s*(\S+)$/gm)].map((m) => m[1]);
    expect(images).toEqual([
      "vaultwarden/server@sha256:efb3cde962015fcc036b2ea625242248611943b27212ebf4392841fb30fad055",
    ]);
  });
});
