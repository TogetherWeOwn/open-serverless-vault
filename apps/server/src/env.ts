// SPDX-License-Identifier: AGPL-3.0-or-later
import type { AuthRequestHub } from "./do/auth-request-hub";
import type { ConnLease } from "./do/conn-lease";
import type { UserHub } from "./do/user-hub";

/** Bindings declared in `wrangler.jsonc`. IDs are omitted: provisioned on deploy. No KV. */
export interface Env {
  DB: D1Database;
  BLOBS: R2Bucket;
  USER_HUB: DurableObjectNamespace<UserHub>;
  AUTH_REQUEST_HUB: DurableObjectNamespace<AuthRequestHub>;
  CONN_LEASE: DurableObjectNamespace<ConnLease>;
  JOBS: Queue;
  BACKUP_WF: Workflow;
  PURGE_WF: Workflow;
  KEYROT_WF: Workflow;
  RL_GLOBAL: RateLimit;
  RL_CLIENT: RateLimit;
  /**
   * Admin and secret bindings (ADR-008 §8.2, §8.5). All optional in code:
   * deploy tooling (card 14) provisions the required ones, and the admin
   * routes answer fail-closed when one they need is absent. Card 9 owns
   * startup validation (`OSV-CONFIG-005`); until then each reader validates
   * the format of the secret it uses. Access-token verification uses the
   * public `server_keys` set, never these secrets.
   */
  /** Row 5: 20 Crockford characters. Present until the seal, then deleted. */
  ADMIN_SETUP_TOKEN?: string;
  /** Row 1: `<kid>.<key>` root format. Needed for signing-key wrap/rotation only. */
  JWT_KEY_WRAP?: string;
  /** Row 3: `<kid>.<key>` root format. Keys the Tier 2 throttle HMAC. */
  AUTH_KEK?: string;
  /** Row 4: `<kid>.<key>` root format. Unused before M2 (decoys). */
  PRELOGIN_KEY?: string;
  /**
   * Configured origin host (`vault.example.com`), never the request Host.
   * Deploy tooling sets it; client first-contact also reads it (no default,
   * fails closed when unset).
   */
  DOMAIN?: string;
  /** Displayed on the diagnostics row; deploy tooling sets all three. */
  APP_VERSION?: string;
  DEPLOY_GIT_HASH?: string;
  DEPLOY_DATE_UTC?: string;
  /** Upload cap in bytes (default 100 MB); the numbers card owns the value. */
  MAX_UPLOAD_BYTES?: string;
  /** Zone body limit in bytes for the Files row (default 100 MB). */
  ZONE_BODY_LIMIT?: string;
  /**
   * Client first-contact settings (`[vars]` in `wrangler.jsonc`). All optional:
   * an absent var falls back to the code default (`services/config`).
   */
  SIGNUPS_ALLOWED?: string;
  CLIENT_SUPPRESS_ONBOARDING?: string;
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS?: string;
  SERVER_VERSION?: string;
  GIT_HASH?: string;
}
