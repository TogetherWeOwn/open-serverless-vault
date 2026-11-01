// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R2 streaming blob store. All bytes travel as streams: `put` accepts a
 * `ReadableStream` and pipes it to R2 without buffering, `get` returns the
 * object's stream to the caller. No public route uses this module in M1.
 *
 * Rules (R6 §5): server-generated keys only (see `./keys`), no presigned
 * URLs (a presigned URL is a bearer capability that bypasses our
 * authorization), deletes are delayed via `trash/` and swept later.
 */
import { assertManagedKey, trashKeyFor } from "./keys";

export class BlobNotFoundError extends Error {
  override name = "BlobNotFoundError";
}

export interface PutBlobOptions {
  contentType?: string;
  /** SHA-256 hex of the plaintext bytes, recorded in custom metadata. */
  sha256Hex?: string;
}

export interface GetBlobOptions {
  offset?: number;
  length?: number;
}

function putOptions(options: PutBlobOptions): R2PutOptions {
  const put: R2PutOptions = {};
  if (options.contentType !== undefined) {
    put.httpMetadata = { contentType: options.contentType };
  }
  if (options.sha256Hex !== undefined) {
    put.customMetadata = { sha256: options.sha256Hex };
  }
  return put;
}

/**
 * Stream `body` into `key`. The key must be server-generated (see `./keys`):
 * raw client paths are rejected before touching R2. Stream bodies need a
 * known length (a `FixedLengthStream` half): R2 rejects plain streams.
 */
export async function putBlob(
  bucket: R2Bucket,
  key: string,
  body: ReadableStream | ArrayBuffer | string,
  options: PutBlobOptions = {},
): Promise<R2Object> {
  assertManagedKey(key);
  const stored = await bucket.put(key, body as ReadableStream, putOptions(options));
  if (stored === null) {
    throw new Error(`r2 put returned null for ${key}`);
  }
  return stored;
}

/** Stream an object back. Returns `null` when the key does not exist. */
export async function getBlob(
  bucket: R2Bucket,
  key: string,
  options: GetBlobOptions = {},
): Promise<R2ObjectBody | null> {
  assertManagedKey(key);
  if (options.length !== undefined) {
    return bucket.get(key, { range: { offset: options.offset ?? 0, length: options.length } });
  }
  if (options.offset !== undefined) {
    return bucket.get(key, { range: { offset: options.offset } });
  }
  return bucket.get(key);
}

/** Headers and size without the bytes. Returns `null` when absent. */
export async function headBlob(bucket: R2Bucket, key: string): Promise<R2Object | null> {
  assertManagedKey(key);
  return bucket.head(key);
}

/** Immediate delete. Prefer {@link moveBlobToTrash} for user-visible data. */
export async function deleteBlob(bucket: R2Bucket, key: string): Promise<void> {
  assertManagedKey(key);
  await bucket.delete(key);
}

/**
 * Delayed delete: stream the object to its `trash/` key (with a `trashedAt`
 * marker), then delete the source. R2 has no server-side copy, so the bytes
 * stream isolate → R2 → isolate → R2 without ever being buffered whole.
 */
export async function moveBlobToTrash(bucket: R2Bucket, key: string): Promise<string> {
  assertManagedKey(key);
  const source = await bucket.get(key);
  if (source === null) {
    throw new BlobNotFoundError(`no blob at ${key}`);
  }
  const trashKey = trashKeyFor(key);
  const put: R2PutOptions = {
    customMetadata: { ...(source.customMetadata ?? {}), trashedAt: new Date().toISOString() },
  };
  if (source.httpMetadata !== undefined) {
    put.httpMetadata = source.httpMetadata;
  }
  await bucket.put(trashKey, source.body, put);
  await bucket.delete(key);
  return trashKey;
}

/** Multipart upload session. Parts stream like single puts (R6 §5 decision 1). */
export interface MultipartSession {
  readonly key: string;
  readonly uploadId: string;
}

export async function startMultipartUpload(
  bucket: R2Bucket,
  key: string,
  options: PutBlobOptions = {},
): Promise<MultipartSession> {
  assertManagedKey(key);
  const upload = await bucket.createMultipartUpload(key, putOptions(options));
  return { key, uploadId: upload.uploadId };
}

export async function uploadPart(
  bucket: R2Bucket,
  session: MultipartSession,
  partNumber: number,
  body: ReadableStream | ArrayBuffer | string,
): Promise<R2UploadedPart> {
  assertManagedKey(session.key);
  const upload = bucket.resumeMultipartUpload(session.key, session.uploadId);
  return upload.uploadPart(partNumber, body as ReadableStream);
}

export async function completeMultipartUpload(
  bucket: R2Bucket,
  session: MultipartSession,
  parts: R2UploadedPart[],
): Promise<R2Object> {
  assertManagedKey(session.key);
  const upload = bucket.resumeMultipartUpload(session.key, session.uploadId);
  const completed = await upload.complete(parts);
  if (completed === null) {
    throw new Error(`r2 multipart complete returned null for ${session.key}`);
  }
  return completed;
}

/** Abort the upload (free). Call when the D1 commit fails or sizes mismatch. */
export async function abortMultipartUpload(
  bucket: R2Bucket,
  session: MultipartSession,
): Promise<void> {
  assertManagedKey(session.key);
  const upload = bucket.resumeMultipartUpload(session.key, session.uploadId);
  await upload.abort();
}
