// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Personal route×field class inventory (A3 §10.5, AN-ZK-06) with the KEY-07
 * key-modifying route list, plus the shared dispatcher that validates one
 * write body before its batch is built (A2 AZ-R15: validate before write).
 *
 * Method: the org review's C5 inventory method applied to the R2 §B–§C
 * personal write surface. Every EncString-bearing and public-key request
 * field on those routes — including fields nested inside
 * `accountKeys` / `masterPasswordUnlock` bodies (R-3; `userDecryptionOptions`
 * is response-side material per the parity matrix, never a request field) —
 * is declared here with its §10.5 class and validated on write;
 * anything intentionally passed through unchecked is declared field by
 * field in `passthrough` with its reason, so the exception set is
 * reviewable instead of being a prose adjective. Stored values
 * round-trip byte-identically: validation is write-side syntax, never
 * normalisation. Rejection is a route-level 400 with nothing written.
 *
 * Scoping rule: `passthrough` covers string fields only — verifier-input
 * hashes and OTPs (their own A3 §3.2/AN-TOK-06/OTP-HASH bounds, never
 * §10.5), opaque compared-or-stored identifiers (push tokens, key ids),
 * EncString-shaped positions the server ignores, and non-EncString
 * strings inside otherwise-validated subtrees (dates, SSH key material).
 * Pure structural strings (emails, uuids, JWTs, access codes, KDF salts)
 * never hold EncString material per the contracts and need no entry.
 * Out-of-scope surfaces are named in {@link DEFERRED_ROUTES}, never
 * silently omitted.
 *
 * Placement: this file lives in `auth/` because only `auth/` (and the
 * `<root>` shell) may import `crypto/` under the A1 §1.3 import rows, and
 * `http/` may import `auth/`. Route handlers (which land on later cards)
 * call {@link validateRouteFields} before delegating to `services/`,
 * which can reach neither `crypto/` nor `auth/`.
 */

import { type EncStringClass, validateEncString } from "../crypto/encstring";

/**
 * A terminal class that also accepts an encrypted-field subtree: the value
 * itself must be an object or array, every string leaf beneath it must
 * validate against the class, while numbers, booleans and nulls beneath the
 * root stay structural (type discriminators, flags, indices). A bare {@link EncStringClass} leaf is scalar-only instead: the
 * value must be one EncString string — absent or null skips, anything else
 * (including `{}` and `[]`, which hold no EncString material) violates — so a
 * malformed body can never pass a scalar field by containing no strings.
 */
export interface SubtreeTerminal {
  readonly subtree: EncStringClass;
}

/** One field rule: a scalar §10.5 class, an encrypted-field subtree, or a nested value. */
export type FieldRule = EncStringClass | FieldTree | SubtreeTerminal;

export interface FieldTree {
  readonly [path: string]: FieldRule;
}

/** Declared classes plus named pass-through exceptions for one route. */
export interface RouteFieldSpec {
  /** Field path → class or subtree. `*` matches any single segment. */
  readonly fields: FieldTree;
  /** Intentionally unchecked string field path → reason. */
  readonly passthrough: Record<string, string>;
  readonly note: string;
}

/**
 * Shared CipherRequest shape (R2 C-M2), relative paths. The cipher root
 * mixes EncStrings with uuid/date scalars, so it is enumerated leaf by
 * leaf; the fixed-shape type objects (`card`, `identity`, …) hold only
 * EncStrings besides numeric discriminators, so a terminal class covers
 * every string leaf beneath them. `login` and `passwordHistory` carry
 * date strings and are enumerated instead.
 */
const CIPHER_REQUEST: FieldTree = {
  name: "symmetric",
  notes: "symmetric",
  key: "symmetric",
  login: {
    username: "symmetric",
    password: "symmetric",
    totp: "symmetric",
    uris: { "*": { uri: "symmetric" } },
  },
  // Fixed-shape encrypted objects: every string leaf beneath them is
  // EncString material, so they are subtree terminals, not scalars.
  card: { subtree: "symmetric" },
  identity: { subtree: "symmetric" },
  secureNote: { subtree: "symmetric" },
  sshKey: { privateKey: "symmetric" },
  bankAccount: { subtree: "symmetric" },
  driversLicense: { subtree: "symmetric" },
  passport: { subtree: "symmetric" },
  fields: { subtree: "symmetric" },
  passwordHistory: { "*": { password: "symmetric" } },
  attachments2: { "*": { fileName: "symmetric", key: "symmetric" } },
};

/** PasswordOrOtpData pass-throughs (R2 B.0): verifier/OTP bounds, not §10.5. */
const SECRET_VERIFICATION_PASSTHROUGH: Record<string, string> = {
  masterPasswordHash: "verifier input under the A3 §3.2 input bound (AN-TOK-06), never §10.5",
  otp: "protected-action OTP (consumed or kept per route), never §10.5",
};

/**
 * The inventory, keyed `METHOD path`. Every served write route must appear
 * here (the completeness test reads the router table), as must every
 * known R2 §B–§C personal write route, served or not — routes that land on
 * later cards validate against this table from day one.
 *
 * An empty subtree (e.g. `authenticationData: {}`) requires an object in
 * that position but leaves its contents unchecked: verifier input under the
 * A3 §3.2 bound, never §10.5 material. Scalar leaves never accept nested
 * values; only the cipher leaves marked `subtree` do (fixed-shape encrypted
 * objects whose every string leaf is EncString material).
 */
export const FIELD_INVENTORY: Record<string, RouteFieldSpec> = {
  // Registration finish (R2 §A.2; unauthenticated, but the member pair and
  // wrapped user key it stores are the most security-critical fields here).
  "POST /identity/accounts/register/finish": {
    fields: {
      masterPasswordUnlock: { masterKeyWrappedUserKey: "symmetric" },
      masterPasswordAuthentication: {},
      userAsymmetricKeys: { encryptedPrivateKey: "symmetric", publicKey: "public-key" },
      keys: { encryptedPrivateKey: "symmetric", publicKey: "public-key" },
      key: "symmetric",
      userSymmetricKey: "symmetric",
    },
    passthrough: {
      "masterPasswordAuthentication.masterPasswordAuthenticationHash":
        "verifier input under the A3 §3.2 input bound, never §10.5",
      masterPasswordHash: "legacy verifier input under the A3 §3.2 input bound, never §10.5",
    },
    note: "New shape (authenticationData+unlockData, KDF equality and salt==email checked on the route) and legacy flat shape; `keys` is the `userAsymmetricKeys` alias.",
  },
  // Account writes (R2 §B.1).
  "POST /api/accounts/password": {
    fields: {
      authenticationData: {},
      unlockData: { masterKeyWrappedUserKey: "symmetric" },
      key: "symmetric",
    },
    passthrough: {
      "authenticationData.masterPasswordAuthenticationHash":
        "verifier input under the A3 §3.2 input bound, never §10.5",
      masterPasswordHash: "legacy verifier input under the A3 §3.2 input bound, never §10.5",
      newMasterPasswordHash: "legacy verifier input under the A3 §3.2 input bound, never §10.5",
    },
    note: "PasswordChange: current shape wins when both are present; only the hash and the user key change.",
  },
  "POST /api/accounts/set-password": {
    fields: {
      key: "symmetric",
      keys: { encryptedPrivateKey: "symmetric", publicKey: "public-key" },
    },
    passthrough: {
      masterPasswordHash: "verifier input under the A3 §3.2 input bound, never §10.5",
    },
    note: "Flat KDF fields are structural (range-checked on the route); `keys` is optional.",
  },
  "POST /api/accounts/kdf": {
    fields: {
      authenticationData: {},
      unlockData: { masterKeyWrappedUserKey: "symmetric" },
      key: "symmetric",
    },
    passthrough: {
      "authenticationData.masterPasswordAuthenticationHash":
        "verifier input under the A3 §3.2 input bound, never §10.5",
      masterPasswordHash: "verifier input under the A3 §3.2 input bound, never §10.5",
      newMasterPasswordHash: "verifier input under the A3 §3.2 input bound, never §10.5",
    },
    note: "ChangeKdf: the KDF taken from `unlockData` is stored; equality and salt==email checked on the route.",
  },
  "POST /api/accounts/key-management/rotate-user-account-keys": {
    fields: {
      accountUnlockData: {
        masterPasswordUnlockData: { masterKeyEncryptedUserKey: "symmetric" },
        emergencyAccessUnlockData: { "*": { keyEncrypted: "key-sharing" } },
        organizationAccountRecoveryUnlockData: { "*": { resetPasswordKey: "key-sharing" } },
      },
      accountKeys: {
        userKeyEncryptedAccountPrivateKey: "symmetric",
        accountPublicKey: "public-key",
      },
      accountData: {
        ciphers: { "*": CIPHER_REQUEST },
        folders: { "*": { name: "symmetric" } },
        sends: { "*": { key: "symmetric" } },
      },
    },
    passthrough: {
      oldMasterKeyAuthenticationHash: "verifier input, never §10.5",
      "accountUnlockData.masterPasswordUnlockData.masterKeyAuthenticationHash":
        "verifier input, never §10.5",
    },
    note: "RotateKeys: `accountPublicKey` must equal the stored key; `resetPasswordKey` and each grant's `keyEncrypted` are the key-sharing class by name (A3 §10.5); rotation carries sends as `{id, key}` only (R2 §B RotateKeys), so `key` is the only Send field the rotation writes.",
  },
  "POST /api/accounts/email": {
    fields: { key: "symmetric" },
    passthrough: {
      masterPasswordHash: "verifier input under the A3 §3.2 input bound, never §10.5",
      newMasterPasswordHash: "verifier input under the A3 §3.2 input bound, never §10.5",
      token: "one-shot email-change token (short-code HMAC bound), never §10.5",
    },
    note: "ChangeEmail: email/token pending state is route logic; only the re-wrapped user key validates here.",
  },
  "POST /api/accounts/keys": {
    fields: { encryptedPrivateKey: "symmetric", publicKey: "public-key" },
    passthrough: {},
    note: "R-2 write-once CAS: refuses when either path already stored the pair; nothing is written on refusal.",
  },
  "POST /api/accounts/verify-password": {
    fields: {},
    passthrough: {
      masterPasswordHash: "verifier input under the A3 §3.2 input bound, never §10.5",
    },
    note: "No EncString fields; listed so the served-write completeness check covers it.",
  },
  "POST /api/accounts/api-key": {
    fields: {},
    passthrough: { ...SECRET_VERIFICATION_PASSTHROUGH },
    note: "Creates the personal API key on first call only; verification only.",
  },
  "POST /api/accounts/rotate-api-key": {
    fields: {},
    passthrough: { ...SECRET_VERIFICATION_PASSTHROUGH },
    note: "Issues a new API key; sessions stay valid (no stamp reset).",
  },
  "POST /api/accounts/security-stamp": {
    fields: {},
    passthrough: { ...SECRET_VERIFICATION_PASSTHROUGH },
    note: "Deauthorizes sessions; verification only.",
  },
  "DELETE /api/accounts": {
    fields: {},
    passthrough: { ...SECRET_VERIFICATION_PASSTHROUGH },
    note: "Account delete (and the legacy POST /api/accounts/delete alias); verification only.",
  },
  "POST /api/accounts/delete": {
    fields: {},
    passthrough: { ...SECRET_VERIFICATION_PASSTHROUGH },
    note: "Legacy alias of DELETE /api/accounts (Bitwarden Obsolete).",
  },
  "POST /api/accounts/email-token": {
    fields: {},
    passthrough: {
      masterPasswordHash: "verifier input under the A3 §3.2 input bound, never §10.5",
    },
    note: "Stores the pending email and mails the token; verification only.",
  },
  "POST /api/accounts/request-otp": {
    fields: {},
    passthrough: {},
    note: "No body; replaces the protected-action token.",
  },
  "POST /api/accounts/verify-otp": {
    fields: {},
    passthrough: { OTP: "protected-action OTP (consumed), never §10.5" },
    note: "`otp` alias accepted with the same bound.",
  },
  "POST /api/accounts/profile": {
    fields: {},
    passthrough: {},
    note: "Plaintext profile strings (`name` ≤ 50 bytes, `culture` ignored); no EncString fields.",
  },
  "PUT /api/accounts/profile": {
    fields: {},
    passthrough: {},
    note: "Same shape as the POST alias.",
  },
  "PUT /api/accounts/avatar": {
    fields: {},
    passthrough: {},
    note: "`avatarColor` is an HTML hex color string, never an EncString.",
  },
  "POST /api/accounts/key-management/user-key-id": {
    fields: {},
    passthrough: {
      userKeyId: "opaque key id, equality-compared only (R-2/KID-1), never §10.5-validated",
    },
    note: "Write-once backfill (422 on repeat); overwritten only by key-replacing routes.",
  },
  "POST /api/accounts/verify-email": {
    fields: {},
    passthrough: {},
    note: "No body; sends the verify mail.",
  },
  "POST /api/accounts/verify-email-token": {
    fields: {},
    passthrough: {},
    note: "`userId` plus the signed token JWT: structural, never §10.5.",
  },
  "POST /api/accounts/delete-recover": {
    fields: {},
    passthrough: {},
    note: "`email` only; identical response for unknown emails.",
  },
  "POST /api/accounts/delete-recover-token": {
    fields: {},
    passthrough: {},
    note: "`userId` plus the one-shot token JWT: structural, never §10.5.",
  },
  "POST /api/accounts/password-hint": {
    fields: {},
    passthrough: {},
    note: "`email` only; the hint itself never appears in a response body.",
  },
  // Device routes (R2 §B.2).
  "PUT /api/devices/identifier/{id}/token": {
    fields: {},
    passthrough: {
      pushToken:
        "opaque device token stored verbatim on the calling device (F-B-27); genuinely structureless",
    },
    note: "The path id is ignored: the calling device is updated whatever it says (A2 §4.8).",
  },
  "POST /api/devices/identifier/{id}/token": {
    fields: {},
    passthrough: {
      pushToken:
        "opaque device token stored verbatim on the calling device (F-B-27); genuinely structureless",
    },
    note: "Legacy alias of the PUT route.",
  },
  "PUT /api/devices/identifier/{id}/clear-token": {
    fields: {},
    passthrough: {},
    note: "Unauthenticated path-only route (rate-limited); no body.",
  },
  "POST /api/devices/identifier/{id}/clear-token": {
    fields: {},
    passthrough: {},
    note: "Legacy alias of the PUT route.",
  },
  // Auth-request routes (R2 §B.3).
  "POST /api/auth-requests": {
    fields: { publicKey: "public-key" },
    passthrough: {},
    note: "Anonymous creation; email/accessCode/deviceIdentifier bind the request (A3 §6.3), never §10.5.",
  },
  "PUT /api/auth-requests/{id}": {
    fields: { key: "auth-request", masterPasswordHash: "auth-request" },
    passthrough: {},
    note: "Approval: `key` is type-4 only; `masterPasswordHash` is NOT a verifier input (TWO-525 RC-1) — when present it must be type-4 (AN-LWD-15), and absence/null skips it. Denial still returns 200 with the row deleted.",
  },
  // Cipher writes, personal scope (R2 §C.2–§C.5; org-touching routes defer to M4).
  "POST /api/ciphers": {
    fields: CIPHER_REQUEST,
    passthrough: {
      encryptedByKeyId: "opaque key id, equality-compared only (R-2/KID-1), never §10.5",
      data: "Bitwarden-only blob, never read by the server",
      attachments: "legacy id→fileName map, ignored by the server",
      "login.passwordRevisionDate": "date string, not EncString material",
      "passwordHistory.*.lastUsedDate": "date string, not EncString material",
      lastKnownRevisionDate: "date string, not EncString material",
      archivedDate: "date string, not EncString material",
      "sshKey.publicKey": "SSH-format key material, opaque per §3.7, not §10.5",
      "sshKey.keyFingerprint": "fingerprint string, opaque per §3.7, not §10.5",
    },
    note: "`encryptedFor` must be the caller (422 otherwise); `folderId`/`organizationId` are structural uuids.",
  },
  "PUT /api/ciphers/{id}": {
    fields: CIPHER_REQUEST,
    passthrough: {
      encryptedByKeyId: "opaque key id, equality-compared only (R-2/KID-1), never §10.5",
      data: "Bitwarden-only blob, never read by the server",
      attachments: "legacy id→fileName map, ignored by the server",
      "login.passwordRevisionDate": "date string, not EncString material",
      "passwordHistory.*.lastUsedDate": "date string, not EncString material",
      lastKnownRevisionDate: "date string, not EncString material",
      archivedDate: "date string, not EncString material",
      "sshKey.publicKey": "SSH-format key material, opaque per §3.7, not §10.5",
      "sshKey.keyFingerprint": "fingerprint string, opaque per §3.7, not §10.5",
    },
    note: "`encryptedFor` must still be present but is not compared on update.",
  },
  "POST /api/ciphers/{id}": {
    fields: CIPHER_REQUEST,
    passthrough: {
      encryptedByKeyId: "opaque key id, equality-compared only (R-2/KID-1), never §10.5",
      data: "Bitwarden-only blob, never read by the server",
      attachments: "legacy id→fileName map, ignored by the server",
      "login.passwordRevisionDate": "date string, not EncString material",
      "passwordHistory.*.lastUsedDate": "date string, not EncString material",
      lastKnownRevisionDate: "date string, not EncString material",
      archivedDate: "date string, not EncString material",
      "sshKey.publicKey": "SSH-format key material, opaque per §3.7, not §10.5",
      "sshKey.keyFingerprint": "fingerprint string, opaque per §3.7, not §10.5",
    },
    note: "Legacy alias of PUT /api/ciphers/{id} (Bitwarden Obsolete).",
  },
  "PUT /api/ciphers/{id}/admin": {
    fields: CIPHER_REQUEST,
    passthrough: {
      encryptedByKeyId: "opaque key id, equality-compared only (R-2/KID-1), never §10.5",
      data: "Bitwarden-only blob, never read by the server",
      attachments: "legacy id→fileName map, ignored by the server",
      "login.passwordRevisionDate": "date string, not EncString material",
      "passwordHistory.*.lastUsedDate": "date string, not EncString material",
      lastKnownRevisionDate: "date string, not EncString material",
      archivedDate: "date string, not EncString material",
      "sshKey.publicKey": "SSH-format key material, opaque per §3.7, not §10.5",
      "sshKey.keyFingerprint": "fingerprint string, opaque per §3.7, not §10.5",
    },
    note: "Parity alias with no admin path: identical pipeline to PUT /api/ciphers/{id}.",
  },
  "POST /api/ciphers/{id}/admin": {
    fields: CIPHER_REQUEST,
    passthrough: {
      encryptedByKeyId: "opaque key id, equality-compared only (R-2/KID-1), never §10.5",
      data: "Bitwarden-only blob, never read by the server",
      attachments: "legacy id→fileName map, ignored by the server",
      "login.passwordRevisionDate": "date string, not EncString material",
      "passwordHistory.*.lastUsedDate": "date string, not EncString material",
      lastKnownRevisionDate: "date string, not EncString material",
      archivedDate: "date string, not EncString material",
      "sshKey.publicKey": "SSH-format key material, opaque per §3.7, not §10.5",
      "sshKey.keyFingerprint": "fingerprint string, opaque per §3.7, not §10.5",
    },
    note: "Legacy alias of PUT /api/ciphers/{id}/admin (Bitwarden Obsolete).",
  },
  "PUT /api/ciphers/{id}/partial": {
    fields: {},
    passthrough: {},
    note: "Per-user folder and favorite only (`folderId` uuid, `favorite` bool); no EncString fields.",
  },
  "POST /api/ciphers/{id}/partial": {
    fields: {},
    passthrough: {},
    note: "Legacy alias of PUT /api/ciphers/{id}/partial (Bitwarden Obsolete).",
  },
  "DELETE /api/ciphers/{id}": {
    fields: {},
    passthrough: {},
    note: "Path id only; hard delete.",
  },
  "DELETE /api/ciphers/{id}/admin": {
    fields: {},
    passthrough: {},
    note: "Parity alias with no admin path: identical to DELETE /api/ciphers/{id}.",
  },
  "POST /api/ciphers/{id}/delete": {
    fields: {},
    passthrough: {},
    note: "Legacy hard-delete alias (Bitwarden Obsolete).",
  },
  "POST /api/ciphers/{id}/delete-admin": {
    fields: {},
    passthrough: {},
    note: "Legacy hard-delete alias (Bitwarden Obsolete).",
  },
  "PUT /api/ciphers/{id}/delete": {
    fields: {},
    passthrough: {},
    note: "Path id only; soft delete (trashed).",
  },
  "PUT /api/ciphers/{id}/delete-admin": {
    fields: {},
    passthrough: {},
    note: "Parity alias with no admin path: identical to PUT /api/ciphers/{id}/delete.",
  },
  "DELETE /api/ciphers": {
    fields: {},
    passthrough: {},
    note: "Bulk hard delete by `{ids}` uuid set; per-id B-1 check.",
  },
  "DELETE /api/ciphers/admin": {
    fields: {},
    passthrough: {},
    note: "Parity alias with no admin path: identical to DELETE /api/ciphers.",
  },
  "PUT /api/ciphers/restore": {
    fields: {},
    passthrough: {},
    note: "Bulk restore by `{ids}` uuid set.",
  },
  "PUT /api/ciphers/restore-admin": {
    fields: {},
    passthrough: {},
    note: "Parity alias with no admin path: identical to PUT /api/ciphers/restore.",
  },
  "POST /api/ciphers/move": {
    fields: {},
    passthrough: {},
    note: "Per-user folder links by `{folderId, ids}` uuids; ids filtered to B-1-visible ciphers.",
  },
  "PUT /api/ciphers/move": {
    fields: {},
    passthrough: {},
    note: "Alias of POST /api/ciphers/move.",
  },
  "POST /api/ciphers/purge": {
    fields: {},
    passthrough: { ...SECRET_VERIFICATION_PASSTHROUGH },
    note: "Destroys all personally owned ciphers and folders; verification only.",
  },
  "PUT /api/ciphers/{id}/archive": {
    fields: {},
    passthrough: {},
    note: "Path id only; per-user archive row.",
  },
  "PUT /api/ciphers/archive": {
    fields: {},
    passthrough: {},
    note: "Bulk archive by `{ids}` uuid set.",
  },
  "PUT /api/ciphers/{id}/unarchive": {
    fields: {},
    passthrough: {},
    note: "Path id only; removes the per-user archive row.",
  },
  "PUT /api/ciphers/unarchive": {
    fields: {},
    passthrough: {},
    note: "Bulk unarchive by `{ids}` uuid set.",
  },
  "POST /api/ciphers/{id}/attachment/v2": {
    fields: { key: "symmetric", fileName: "symmetric" },
    passthrough: {},
    note: "AttachmentRequest (C-M4): declared size creates the row; the bytes arrive on the follow-up POST.",
  },
  "POST /api/ciphers/{id}/attachment": {
    fields: { key: "symmetric" },
    passthrough: {
      fileName:
        "multipart filename carrying the encrypted name, validated at the route from multipart metadata rather than the JSON body, never §10.5 here",
    },
    note: "Legacy one-step upload (multipart): the filename carries the encrypted name and is validated at the route from the multipart metadata.",
  },
  "POST /api/ciphers/{id}/attachment-admin": {
    fields: { key: "symmetric" },
    passthrough: {
      fileName:
        "multipart filename carrying the encrypted name, validated at the route from multipart metadata rather than the JSON body, never §10.5 here",
    },
    note: "Parity alias of the legacy upload with no admin path.",
  },
  "POST /api/ciphers/{id}/attachment/{attId}/share": {
    fields: { key: "symmetric" },
    passthrough: {
      fileName:
        "multipart filename carrying the encrypted name, validated at the route from multipart metadata rather than the JSON body, never §10.5 here",
    },
    note: "Deletes the old attachment and creates a new legacy one (multipart, not atomic).",
  },
  "DELETE /api/ciphers/{id}/attachment/{attId}": {
    fields: {},
    passthrough: {},
    note: "Path ids only.",
  },
  "DELETE /api/ciphers/{id}/attachment/{attId}/admin": {
    fields: {},
    passthrough: {},
    note: "Parity alias with no admin path.",
  },
  "POST /api/ciphers/{id}/attachment/{attId}/delete": {
    fields: {},
    passthrough: {},
    note: "Legacy alias of the attachment DELETE (Bitwarden Obsolete).",
  },
  "POST /api/ciphers/{id}/attachment/{attId}/delete-admin": {
    fields: {},
    passthrough: {},
    note: "Legacy alias of the attachment admin DELETE (Bitwarden Obsolete).",
  },
  "POST /api/ciphers/import": {
    fields: {
      ciphers: { "*": CIPHER_REQUEST },
      folders: { "*": { name: "symmetric" } },
    },
    passthrough: {
      "ciphers.*.encryptedByKeyId":
        "opaque key id, equality-compared only (R-2/KID-1), never §10.5",
      "ciphers.*.data": "Bitwarden-only blob, never read by the server",
      "ciphers.*.attachments": "legacy id→fileName map, ignored by the server",
      "ciphers.*.login.passwordRevisionDate": "date string, not EncString material",
      "ciphers.*.passwordHistory.*.lastUsedDate": "date string, not EncString material",
      "ciphers.*.lastKnownRevisionDate": "date string, not EncString material",
      "ciphers.*.archivedDate": "date string, not EncString material",
      "ciphers.*.sshKey.publicKey": "SSH-format key material, opaque per §3.7, not §10.5",
      "ciphers.*.sshKey.keyFingerprint": "fingerprint string, opaque per §3.7, not §10.5",
    },
    note: "Each cipher runs B-2 without stale check/events; `folderId` comes only from `folderRelationships` (positional indices, non-string).",
  },
  // Folder writes (R2 §C.7).
  "POST /api/folders": {
    fields: { name: "symmetric" },
    passthrough: { id: "client-supplied id, ignored on create" },
    note: "Folder create.",
  },
  "PUT /api/folders/{id}": {
    fields: { name: "symmetric" },
    passthrough: {},
    note: "Folder rename; revisionDate=now.",
  },
  "POST /api/folders/{id}": {
    fields: { name: "symmetric" },
    passthrough: {},
    note: "Legacy alias of PUT /api/folders/{id} (Bitwarden Obsolete).",
  },
  "DELETE /api/folders/{id}": {
    fields: {},
    passthrough: {},
    note: "Path id only; cipher links are removed, ciphers stay.",
  },
  "POST /api/folders/{id}/delete": {
    fields: {},
    passthrough: {},
    note: "Legacy alias of DELETE /api/folders/{id} (Bitwarden Obsolete).",
  },
  // M1 served writes: no §10.5 EncString-bearing request fields. Listed so
  // the router-table completeness check covers every served write route.
  "POST /admin/setup": {
    fields: {},
    passthrough: {},
    note: "M1 admin onboarding (setup token/password): no §10.5 fields.",
  },
  "PUT /admin/setup": {
    fields: {},
    passthrough: {},
    note: "M1 admin onboarding: no §10.5 fields.",
  },
  "PATCH /admin/setup": {
    fields: {},
    passthrough: {},
    note: "M1 admin onboarding: no §10.5 fields.",
  },
  "DELETE /admin/setup": {
    fields: {},
    passthrough: {},
    note: "M1 admin onboarding: no §10.5 fields.",
  },
  "ALL /admin/setup/*": {
    fields: {},
    passthrough: {},
    note: "M1 SI-06 404 shapes: no §10.5 fields.",
  },
  "POST /admin/api/login": {
    fields: {},
    passthrough: {},
    note: "M1 admin session login (password): no §10.5 fields.",
  },
  "POST /admin/api/session/keepalive": {
    fields: {},
    passthrough: {},
    note: "M1 admin session liveness: no body fields.",
  },
  "POST /admin/api/signout": {
    fields: {},
    passthrough: {},
    note: "M1 admin signout: no body fields.",
  },
  "PUT /admin/api/config/sections/:section": {
    fields: {},
    passthrough: {},
    note: "Typed public boolean/flag edits and structural revision; no §10.5 fields.",
  },
  "POST /admin/api/config/sections/:section/reset": {
    fields: {},
    passthrough: {},
    note: "Structural expected revision only; no §10.5 fields.",
  },
};

/**
 * KEY-07: the only routes that may modify `akey`, `private_key`,
 * `public_key`, the verifier, KDF, email or `key_id` (A3 §10.3, R-2).
 * Every other route writing one of those columns fails the inventory
 * test; the value is the A3 §10.3 flow class plus the reason.
 */
export const KEY_MODIFYING_ROUTES: Record<string, string> = {
  "POST /identity/accounts/register/finish":
    "creates verifier, KDF, akey and the member key pair (A3 §5.3)",
  "POST /api/accounts/password": "keep-class: rewrites verifier and akey (A3 §10.3 common rule)",
  "POST /api/accounts/set-password":
    "set-class: writes KDF, verifier, akey and the optional keypair",
  "POST /api/accounts/kdf": "set-class: writes KDF, verifier and akey",
  "POST /api/accounts/key-management/rotate-user-account-keys":
    "rotation: rewrites payloads, private key, verifier and akey (rule 9)",
  "POST /api/accounts/email": "keep-class plus email: rewrites verifier and akey",
  "POST /api/accounts/keys": "R-2 write-once CAS for the member key pair",
  "POST /api/accounts/key-management/user-key-id":
    "write-once key_id backfill (KID-1; overwritten only by key-replacing routes)",
  "POST /api/accounts/verify-password":
    "conditional verifier iteration upgrade on success only (AN-VER-02/06)",
};

/**
 * R2 §B–§C write routes outside the personal scope, named with the card
 * that owns their inventory extension. They are not validated by this
 * card's dispatcher; adding the route without extending the inventory
 * fails CI on the route's own card.
 */
export const DEFERRED_ROUTES: Record<string, string> = {
  "POST /api/ciphers/create": "M4 org vault cards (org create + share pipeline)",
  "POST /api/ciphers/admin": "M4 org vault cards (parity alias of org create)",
  "PUT /api/ciphers/{id}/share": "M4 org vault cards (moves into an org)",
  "POST /api/ciphers/{id}/share": "M4 org vault cards (legacy share alias)",
  "PUT /api/ciphers/share": "M4 org vault cards (bulk share)",
  "PUT /api/ciphers/{id}/collections": "M4 org vault cards (collection assignment)",
  "POST /api/ciphers/{id}/collections": "M4 org vault cards (legacy alias)",
  "PUT /api/ciphers/{id}/collections_v2": "M4 org vault cards (SDK collection assignment)",
  "POST /api/ciphers/{id}/collections_v2": "M4 org vault cards (legacy alias)",
  "PUT /api/ciphers/{id}/collections-admin": "M4 org vault cards (admin collection set)",
  "POST /api/ciphers/{id}/collections-admin": "M4 org vault cards (legacy alias)",
  "POST /api/ciphers/bulk-collections": "M4 org vault cards (bulk collection assignment)",
  "POST /api/ciphers/import-organization": "M4 org vault cards (org import)",
  "GET /api/ciphers/organization-details": "M4 org vault cards (org vault list; read-only)",
  "POST /api/ciphers/purge?organizationId": "M4 org vault cards (Owner-only org purge)",
  "GET /api/two-factor/*": "M3 (2FA provider enrollment and management)",
  "POST /api/two-factor/*": "M3 (2FA provider enrollment and management)",
  "PUT /api/two-factor/*": "M3 (2FA provider enrollment and management)",
  "DELETE /api/two-factor/*": "M3 (2FA provider enrollment and management)",
};

/**
 * Narrows a rule to a subtree terminal. The single-key check keeps this
 * exact: no declared field is ever named `subtree`, so a one-key object
 * carrying a string `subtree` is the marker, never a nested value.
 */
function isSubtreeTerminal(rule: FieldRule): rule is SubtreeTerminal {
  return (
    typeof rule === "object" &&
    rule !== null &&
    Object.keys(rule).length === 1 &&
    typeof (rule as Record<string, unknown>).subtree === "string"
  );
}

/** One rejected field: route, dotted path, and why. */
export interface FieldViolation {
  route: string;
  /** Dotted path of the offending field (array indices as segments). */
  path: string;
  reason: string;
}

function violation(route: string, path: string, reason: string): FieldViolation {
  return { route, path, reason };
}

function isObject(node: unknown): node is Record<string, unknown> {
  return typeof node === "object" && node !== null;
}

function joinPath(prefix: string, segment: string): string {
  return prefix === "" ? segment : `${prefix}.${segment}`;
}

/** First string leaf under `node` failing `cls`, or null. */
function firstBadLeaf(
  route: string,
  node: unknown,
  cls: EncStringClass,
  prefix: string,
): FieldViolation | null {
  if (typeof node === "string") {
    return validateEncString(node, cls)
      ? null
      : violation(route, prefix, `expected ${cls} EncString`);
  }
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      const bad = firstBadLeaf(route, node[i], cls, joinPath(prefix, String(i)));
      if (bad !== null) return bad;
    }
    return null;
  }
  if (isObject(node)) {
    for (const [key, child] of Object.entries(node)) {
      const bad = firstBadLeaf(route, child, cls, joinPath(prefix, key));
      if (bad !== null) return bad;
    }
  }
  // Numbers, booleans and nulls inside a subtree are structural (type
  // discriminators, flags, indices): only strings are EncString material.
  return null;
}

function checkTree(
  route: string,
  tree: FieldTree,
  node: unknown,
  prefix: string,
): FieldViolation | null {
  if (!isObject(node) && !Array.isArray(node)) {
    return violation(route, prefix === "" ? "(body)" : prefix, "expected an object here");
  }
  const record = node as Record<string, unknown>;
  for (const [segment, rule] of Object.entries(tree)) {
    if (segment === "*") {
      const values = Array.isArray(node) ? node : Object.values(record);
      const keys = Array.isArray(node) ? node.map((_, i) => String(i)) : Object.keys(record);
      for (let i = 0; i < values.length; i++) {
        const path = joinPath(prefix, keys[i] ?? String(i));
        if (typeof rule === "string") {
          // Wildcard scalar: same string-only rule as a named scalar, so a
          // future array-of-EncStrings field can never pass vacuously.
          const value = values[i];
          if (typeof value !== "string" || !validateEncString(value, rule)) {
            return violation(
              route,
              path,
              typeof value === "string"
                ? `expected ${rule} EncString`
                : `expected ${rule} EncString, found non-string`,
            );
          }
        } else if (isSubtreeTerminal(rule)) {
          const value = values[i];
          if (!isObject(value) && !Array.isArray(value)) {
            return violation(route, path, `expected an object of ${rule.subtree} EncStrings`);
          }
          const bad = firstBadLeaf(route, value, rule.subtree, path);
          if (bad !== null) return bad;
        } else {
          const bad = checkTree(route, rule, values[i], path);
          if (bad !== null) return bad;
        }
      }
      continue;
    }
    const child = record[segment];
    const path = joinPath(prefix, segment);
    if (child === undefined || child === null) continue;
    if (typeof rule === "string") {
      // Scalar terminal: one EncString string. Nested values hold no scalar
      // EncString material, so they violate instead of passing vacuously.
      if (typeof child !== "string" || !validateEncString(child, rule)) {
        return violation(
          route,
          path,
          typeof child === "string"
            ? `expected ${rule} EncString`
            : `expected ${rule} EncString, found non-string`,
        );
      }
    } else if (isSubtreeTerminal(rule)) {
      // A bare number/boolean at the subtree root holds no EncString
      // material, so it violates instead of passing vacuously. Numbers,
      // booleans and nulls *beneath* the root stay structural (type
      // discriminators, flags) and are still skipped by firstBadLeaf.
      if (!isObject(child) && !Array.isArray(child)) {
        return violation(route, path, `expected an object of ${rule.subtree} EncStrings`);
      }
      const bad = firstBadLeaf(route, child, rule.subtree, path);
      if (bad !== null) return bad;
    } else {
      const bad = checkTree(route, rule, child, path);
      if (bad !== null) return bad;
    }
  }
  return null;
}

/**
 * Validates one write body against the route's declared classes (A2
 * AZ-R15: every handler finishes validation before building its batch).
 * Returns null when the body is clean, else the first offending field.
 * Unknown routes fail closed: a route without declared classes rejects
 * every body, so adding a write route without inventorying it fails CI
 * and can never silently skip validation (AN-ZK-06).
 *
 * Preconditions (pinned so route cards wire the dispatcher the same way):
 * handlers pass the parsed JSON object body (not the raw string); only
 * declared and `passthrough` paths are read — undeclared fields inside a
 * declared route are ignored, never validated and never written by this
 * card's pipeline; undeclared routes reject everything per the fail-closed
 * rule above.
 */
export function validateRouteFields(routeKey: string, body: unknown): FieldViolation | null {
  const spec = FIELD_INVENTORY[routeKey];
  if (spec === undefined) {
    return violation(routeKey, "(route)", "route has no declared field classes");
  }
  return checkTree(routeKey, spec.fields, body, "");
}
