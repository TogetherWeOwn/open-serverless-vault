// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Configuration profiles. Each one is a separate oracle container (oracle/compose.yaml)
 * and a separate local OSV instance with the same settings, because the behaviour under
 * test depends on startup configuration.
 */
export interface Profile {
  /** Path prefix taken from DOMAIN (empty for the root). */
  basePath: string;
  oraclePort: number;
  osvPort: number;
  /** Settings for OSV, as Worker vars. The oracle's equivalents live in compose.yaml. */
  vars: Record<string, string>;
}

const DOMAIN = "https://vault.example.test";

export const PROFILES = {
  default: {
    basePath: "",
    oraclePort: 8180,
    osvPort: 8190,
    vars: { DOMAIN, SIGNUPS_ALLOWED: "true" },
  },
  flags: {
    basePath: "",
    oraclePort: 8181,
    osvPort: 8191,
    vars: {
      DOMAIN,
      SIGNUPS_ALLOWED: "true",
      EXPERIMENTAL_CLIENT_FEATURE_FLAGS:
        " pm-32009-new-item-types, ssh-agent ,enable-basic-auth-response,,bogus",
      CLIENT_SUPPRESS_ONBOARDING: "true",
    },
  },
  closed: {
    basePath: "",
    oraclePort: 8182,
    osvPort: 8192,
    vars: { DOMAIN, SIGNUPS_ALLOWED: "false" },
  },
  subpath: {
    basePath: "/vw",
    oraclePort: 8183,
    osvPort: 8193,
    vars: { DOMAIN: "https://h.example.test/vw", SIGNUPS_ALLOWED: "true" },
  },
} as const satisfies Record<string, Profile>;

export type ProfileName = keyof typeof PROFILES;

export const PROFILE_NAMES = Object.keys(PROFILES) as ProfileName[];

export type Target = "osv" | "oracle";

/** Base URL for a target and profile. Overridable per profile for remote runs. */
export function baseUrl(target: Target, profile: ProfileName): string {
  const p: Profile = PROFILES[profile];
  const envKey = `CONTRACT_${target.toUpperCase()}_${profile.toUpperCase()}_URL`;
  const override = process.env[envKey];
  if (override) return override.replace(/\/$/, "");
  const port = target === "osv" ? p.osvPort : p.oraclePort;
  return `http://127.0.0.1:${port}${p.basePath}`;
}
