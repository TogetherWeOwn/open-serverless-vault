// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Diagnostics subset rows (UX `admin-bootstrap-ux` §3.5, D-S5/D-S7).
 * Presence, never values: no test here may see a secret value, and the
 * report JSON must not contain one either.
 */
import { describe, expect, it } from "vitest";
import manifestJson from "../../migrations/manifest.json";
import { buildDiagnostics, DEFAULT_MAX_UPLOAD } from "../../src/auth/admin-diagnostics";
import { generateToken } from "../../src/auth/admin-token";
import type { AdminStateRow } from "../../src/db/admin";
import { ADMIN_MANIFEST_FILES } from "../../src/db/admin";

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const JWT = `abcdef12.${b64url(crypto.getRandomValues(new Uint8Array(32)))}`;
const KEK = `12345678.${b64url(crypto.getRandomValues(new Uint8Array(32)))}`;

function sealed(): AdminStateRow {
  return {
    state: "sealed",
    setupTokenGen: "abc",
    setupFailCount: 0,
    setupBurned: false,
    setupLastFailAt: null,
    verifierAlg: "pbkdf2-sha256",
    verifierIterations: 600_000,
    verifierSalt: new Uint8Array(32),
    verifierHash: new Uint8Array(32),
    sealedAt: 1_759_000_000_000_000,
    updatedAt: 1_759_000_000_000_000,
  };
}

const BASE = {
  env: {
    APP_VERSION: "1.2.3",
    DEPLOY_GIT_HASH: "abcdef123456",
    DEPLOY_DATE_UTC: "2026-11-01",
    JWT_KEY_WRAP: JWT,
    AUTH_KEK: KEK,
    PRELOGIN_KEY: JWT,
  },
  manifestFiles: ["0001_initial.sql", "0002_admin_audit.sql"],
  appliedMigrations: ["0001_initial.sql", "0002_admin_audit.sql"],
  nowMs: 1_759_000_000_000,
};

describe("buildDiagnostics", () => {
  it("reports the sealed subset with presence-only secrets", () => {
    const report = buildDiagnostics({ ...BASE, admin: sealed() });
    const ids = report.rows.map((r) => r.id);
    expect(ids).toEqual([
      "server",
      "database",
      "files",
      "background",
      "email",
      "push",
      "secrets",
      "admin-setup",
      "signups",
    ]);
    const secrets = report.rows.find((r) => r.id === "secrets");
    expect(secrets?.value).toBe("3 of 3 present");
    expect(secrets?.detail?.map((d) => d.name)).toEqual([
      "JWT_KEY_WRAP",
      "AUTH_KEK",
      "PRELOGIN_KEY",
    ]);
    expect(report.summary.needsLook).toBe(0);
    // Never values: the JSON holds names and statuses, not the roots.
    const json = JSON.stringify(report);
    expect(json).not.toContain(JWT);
    expect(json).not.toContain(KEK);
  });

  it("names missing and wrong-format secrets without values", () => {
    const { PRELOGIN_KEY: _dropped, ...withoutPrelogin } = BASE.env;
    void _dropped;
    const report = buildDiagnostics({
      ...BASE,
      env: { ...withoutPrelogin, AUTH_KEK: "not-a-root" },
      admin: { ...sealed(), state: "unsealed", sealedAt: null },
    });
    const secrets = report.rows.find((r) => r.id === "secrets");
    expect(secrets?.needsLook).toBe(true);
    expect(secrets?.value).toContain("AUTH_KEK is in the wrong format");
    expect(secrets?.value).toContain("PRELOGIN_KEY is missing");
    const names = secrets?.detail?.map((d) => d.name);
    expect(names).toContain("ADMIN_SETUP_TOKEN");
    expect(JSON.stringify(report)).not.toContain("not-a-root");
  });

  it("flags pending migrations and an over-zone upload limit", () => {
    const report = buildDiagnostics({
      ...BASE,
      appliedMigrations: ["0001_initial.sql"],
      env: { ...BASE.env, MAX_UPLOAD_BYTES: String(200 * 1024 * 1024) },
      admin: sealed(),
    });
    expect(report.rows.find((r) => r.id === "database")?.needsLook).toBe(true);
    expect(report.rows.find((r) => r.id === "files")?.needsLook).toBe(true);
    expect(report.summary.needsLook).toBe(2);
  });

  it("treats unreadable d1_migrations as applied, never as pending", () => {
    const report = buildDiagnostics({ ...BASE, appliedMigrations: null, admin: sealed() });
    expect(report.rows.find((r) => r.id === "database")?.needsLook).toBe(false);
  });

  it("warns while a sealed install still holds the setup secret", () => {
    // Generated at runtime: no committed file may hold a well-formed code.
    const token = generateToken(crypto.getRandomValues(new Uint8Array(13)));
    const report = buildDiagnostics({
      ...BASE,
      env: { ...BASE.env, ADMIN_SETUP_TOKEN: token },
      admin: sealed(),
    });
    expect(report.banners).toHaveLength(1);
    expect(JSON.stringify(report)).not.toContain(token);
  });

  it("pins the in-src manifest list to migrations/manifest.json", () => {
    const files = Object.keys((manifestJson as { files?: Record<string, string> }).files ?? {});
    expect([...ADMIN_MANIFEST_FILES]).toEqual(files.sort());
  });

  it("keeps the default upload limit", () => {
    expect(DEFAULT_MAX_UPLOAD).toBe(100 * 1024 * 1024);
  });
});
