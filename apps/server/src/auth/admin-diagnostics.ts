// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin diagnostics subset (UX `admin-bootstrap-ux` §3.5, m1-spec §1.1 A1
 * §5.4 subset, ADR-008 §8.4–§8.6).
 *
 * Presence, never values (D-S5): the Secrets row reports per-name
 * Present/Missing/Wrong format and never the value or its length. The
 * setup-secret banner warns while a sealed install still holds
 * `ADMIN_SETUP_TOKEN` (delete-after-seal, §8.6).
 */

import type { AdminStateRow } from "../db/admin";
import { parseRoot } from "./admin-throttle";
import { canonicalize, isCanonicalCode } from "./admin-token";

export type SecretStatus = "present" | "missing" | "wrong-format";

export interface SecretPresence {
  name: string;
  status: SecretStatus;
}

export interface DiagnosticsRow {
  id: string;
  label: string;
  value: string;
  needsLook: boolean;
  /** Per-name presence list (Secrets row only). */
  detail?: SecretPresence[];
}

export interface DiagnosticsReport {
  rows: DiagnosticsRow[];
  summary: { needsLook: number };
  banners: string[];
  generatedAt: number;
}

export interface DiagnosticsEnv {
  APP_VERSION?: string;
  DEPLOY_GIT_HASH?: string;
  DEPLOY_DATE_UTC?: string;
  MAX_UPLOAD_BYTES?: string;
  ZONE_BODY_LIMIT?: string;
  JWT_KEY_WRAP?: string;
  AUTH_KEK?: string;
  PRELOGIN_KEY?: string;
  ADMIN_SETUP_TOKEN?: string;
}

/** `2026-11-01 10:14 UTC` from epoch microseconds. */
export function formatUtc(us: number): string {
  const d = new Date(Math.floor(us / 1000));
  const pad = (n: number): string => String(n).padStart(2, "0");
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`
  );
}

function formatBytes(n: number): string {
  if (n >= 1024 * 1024 && n % (1024 * 1024) === 0) return `${n / (1024 * 1024)} MB`;
  return `${n} bytes`;
}

function parseBytes(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) return fallback;
  return n;
}

export const DEFAULT_MAX_UPLOAD = 100 * 1024 * 1024;

function checkRoot(secret: string | undefined): SecretStatus {
  if (secret === undefined) return "missing";
  return parseRoot(secret) ? "present" : "wrong-format";
}

function checkSetupToken(secret: string | undefined): SecretStatus {
  if (secret === undefined) return "missing";
  return isCanonicalCode(canonicalize(secret)) ? "present" : "wrong-format";
}

export interface DiagnosticsInput {
  env: DiagnosticsEnv;
  admin: AdminStateRow;
  /** Manifest migration file names in order (schema + pending computation). */
  manifestFiles: string[];
  /** Applied migration names from `d1_migrations`, or null when unreadable. */
  appliedMigrations: string[] | null;
  nowMs: number;
}

/**
 * Build the §3.5 subset. Pure over its inputs (D1 reads happen in the route),
 * so the row logic is unit-testable without a database.
 */
export function buildDiagnostics(input: DiagnosticsInput): DiagnosticsReport {
  const { env, admin, nowMs } = input;
  const rows: DiagnosticsRow[] = [];
  const banners: string[] = [];

  const version = env.APP_VERSION ?? "0.0.0-dev";
  const deployHash = env.DEPLOY_GIT_HASH ?? "unknown";
  const deployDate = env.DEPLOY_DATE_UTC ?? "unknown";
  const shortHash = deployHash.length > 7 ? deployHash.slice(0, 7) : deployHash;
  rows.push({
    id: "server",
    label: "Server",
    value: `Version ${version} · deploy ${shortHash} · ${deployDate}`,
    needsLook: false,
  });

  const schemaNums = input.manifestFiles
    .map((f) => /^\d+/.exec(f)?.[0] ?? "")
    .filter((n) => n !== "");
  const schema = schemaNums.length > 0 ? schemaNums.sort().at(-1) : "0000";
  const applied = new Set(input.appliedMigrations ?? input.manifestFiles);
  const pending = input.manifestFiles.filter((f) => !applied.has(f)).length;
  rows.push({
    id: "database",
    label: "Database",
    value:
      pending > 0
        ? `Connected · schema ${schema} · ${pending} migrations waiting. Run a deploy to apply them.`
        : `Connected · schema ${schema} · no pending migrations`,
    needsLook: pending > 0,
  });

  const maxUpload = parseBytes(env.MAX_UPLOAD_BYTES, DEFAULT_MAX_UPLOAD);
  const zoneLimit = parseBytes(env.ZONE_BODY_LIMIT, DEFAULT_MAX_UPLOAD);
  rows.push({
    id: "files",
    label: "Files",
    value:
      maxUpload > zoneLimit
        ? `Upload limit ${formatBytes(maxUpload)} is above the zone limit ${formatBytes(zoneLimit)}. Large uploads will fail.`
        : `Storage bound · uploads up to ${formatBytes(maxUpload)} (zone limit ${formatBytes(zoneLimit)})`,
    needsLook: maxUpload > zoneLimit,
  });

  // M1 has no durable last-run tracking (no jobs registered yet): the honest
  // answer is "haven't run yet". The jobs card adds durable tracking and the
  // `{time}` variant together.
  rows.push({
    id: "background",
    label: "Background",
    value: "Scheduled jobs haven't run yet",
    needsLook: false,
  });

  rows.push({
    id: "email",
    label: "Email",
    value: "Off. Invites work by link only",
    needsLook: false,
  });
  rows.push({ id: "push", label: "Push", value: "Off", needsLook: false });

  const secrets: SecretPresence[] = [
    { name: "JWT_KEY_WRAP", status: checkRoot(env.JWT_KEY_WRAP) },
    { name: "AUTH_KEK", status: checkRoot(env.AUTH_KEK) },
    { name: "PRELOGIN_KEY", status: checkRoot(env.PRELOGIN_KEY) },
  ];
  if (admin.state !== "sealed") {
    secrets.push({ name: "ADMIN_SETUP_TOKEN", status: checkSetupToken(env.ADMIN_SETUP_TOKEN) });
  }
  const bad = secrets.filter((s) => s.status !== "present");
  const presentCount = secrets.length - bad.length;
  const secretsRow: DiagnosticsRow = {
    id: "secrets",
    label: "Secrets",
    value:
      bad.length === 0
        ? `${presentCount} of ${secrets.length} present`
        : `${bad
            .map(
              (s) => `${s.name} is ${s.status === "missing" ? "missing" : "in the wrong format"}`,
            )
            .join(". ")}.`,
    needsLook: bad.length > 0,
    detail: secrets,
  };
  rows.push(secretsRow);

  if (admin.state === "sealed" && admin.sealedAt !== null) {
    const lastFail =
      admin.setupLastFailAt !== null
        ? ` Last failed setup try ${formatUtc(admin.setupLastFailAt)}.`
        : "";
    rows.push({
      id: "admin-setup",
      label: "Admin setup",
      value: `Done on ${formatUtc(admin.sealedAt)}. Re-arm only with pnpm admin:recover.${lastFail}`,
      needsLook: admin.setupLastFailAt !== null,
    });
    if (env.ADMIN_SETUP_TOKEN !== undefined) {
      banners.push(
        "The setup code is still stored on the server. Run any deploy command to remove it.",
      );
    }
  } else {
    rows.push({
      id: "admin-setup",
      label: "Admin setup",
      value: "Not finished yet. Finish setup at /admin/setup.",
      needsLook: true,
    });
  }

  rows.push({
    id: "signups",
    label: "Sign-ups",
    value: "Closed. Nobody can create an account yet",
    needsLook: false,
  });

  return {
    rows,
    summary: { needsLook: rows.filter((r) => r.needsLook).length },
    banners,
    generatedAt: nowMs,
  };
}
