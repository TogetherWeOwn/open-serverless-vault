// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Server-generated R2 object keys. Callers never supply a raw key: they pass
 * structured ids and this module builds the key. Every store entry point
 * re-validates with {@link assertManagedKey}, so a client-chosen path can
 * never become an object key (R6 §5 decision 4).
 *
 * Layout (A1 §1.1): `att/…` attachments, `send/…` Send files, `backup/…`
 * backup exports, `trash/…` delayed deletes swept by a later Cron job.
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const BACKUP_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

const MANAGED_PREFIXES = ["att/", "send/", "backup/", "trash/"] as const;

export class InvalidBlobKeyError extends Error {
  override name = "InvalidBlobKeyError";
}

/** Lowercase-hyphenated UUID syntax check (server ids, never parsed further). */
export function assertUuid(value: string, what: string): void {
  if (!UUID_RE.test(value)) {
    throw new InvalidBlobKeyError(`invalid ${what}: not a UUID`);
  }
}

/** Attachment bytes for one cipher attachment. Both ids are server-generated. */
export function attachmentKey(cipherId: string, attachmentId: string): string {
  assertUuid(cipherId, "cipher id");
  assertUuid(attachmentId, "attachment id");
  return `att/${cipherId}/${attachmentId}`;
}

/** Send file bytes. Both ids are server-generated. */
export function sendFileKey(sendId: string, fileId: string): string {
  assertUuid(sendId, "send id");
  assertUuid(fileId, "file id");
  return `send/${sendId}/${fileId}`;
}

/** Backup export object. The name is a server-generated run id or timestamp. */
export function backupKey(name: string): string {
  if (!BACKUP_NAME_RE.test(name)) {
    throw new InvalidBlobKeyError("invalid backup name");
  }
  return `backup/${name}`;
}

/**
 * Delayed-delete location for a managed key. Swept by a later Cron job. Each
 * deletion gets its own `deletionId` segment so trashing a reused source key
 * (for example a repeated `backup/<name>`) never overwrites an earlier trash
 * copy still waiting for its sweep.
 */
export function trashKeyFor(key: string, deletionId: string = crypto.randomUUID()): string {
  assertManagedKey(key);
  assertUuid(deletionId, "deletion id");
  if (key.startsWith("trash/")) {
    throw new InvalidBlobKeyError("key is already trashed");
  }
  return `trash/${deletionId}/${key}`;
}

/** True when the key has the exact shape one of the builders produces. */
export function isManagedKey(key: string): boolean {
  const parts = key.split("/");
  const head = parts[0];
  if (head === "att" || head === "send") {
    return parts.length === 3 && UUID_RE.test(parts[1] ?? "") && UUID_RE.test(parts[2] ?? "");
  }
  if (head === "backup") {
    return parts.length === 2 && BACKUP_NAME_RE.test(parts[1] ?? "");
  }
  if (head === "trash") {
    // `trash/<deletion-id>/<managed-key>`: the deletion id keeps every trash
    // copy distinct. The sweeper must never see a nested trash key:
    // `trashKeyFor` refuses to create one, and the trash branch refuses to
    // recognize one.
    if (parts.length < 4 || !UUID_RE.test(parts[1] ?? "")) {
      return false;
    }
    const inner = parts.slice(2).join("/");
    if (inner.startsWith("trash/")) {
      return false;
    }
    return isManagedKey(inner);
  }
  return false;
}

/** Throw unless the key is one this module could have built. */
export function assertManagedKey(key: string): void {
  if (!MANAGED_PREFIXES.some((prefix) => key.startsWith(prefix)) || !isManagedKey(key)) {
    throw new InvalidBlobKeyError("key is not a server-generated blob key");
  }
}
