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
   * ADR-008 root secret (format `<kid>.<key>`); Worker secret, never in
   * repo. Needed for signing-key wrap/rotation only: access-token
   * verification uses the public `server_keys` set, never this secret.
   */
  JWT_KEY_WRAP?: string;
  /**
   * Client first-contact settings (`[vars]` in `wrangler.jsonc`). All optional:
   * an absent var falls back to the code default (`services/config`), except
   * `DOMAIN`, which has no default and fails closed when unset.
   */
  DOMAIN?: string;
  SIGNUPS_ALLOWED?: string;
  CLIENT_SUPPRESS_ONBOARDING?: string;
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS?: string;
  SERVER_VERSION?: string;
  GIT_HASH?: string;
}
