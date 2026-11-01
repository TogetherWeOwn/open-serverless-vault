// SPDX-License-Identifier: AGPL-3.0-or-later
import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  attachmentKey,
  backupKey,
  InvalidBlobKeyError,
  isManagedKey,
  sendFileKey,
  trashKeyFor,
} from "../src/storage/keys";
import {
  abortMultipartUpload,
  BlobNotFoundError,
  completeMultipartUpload,
  deleteBlob,
  getBlob,
  headBlob,
  moveBlobToTrash,
  putBlob,
  startMultipartUpload,
  uploadPart,
} from "../src/storage/store";

const CIPHER_ID = "11111111-1111-4111-8111-111111111111";
const ATTACHMENT_ID = "22222222-2222-4222-8222-222222222222";
const SEND_ID = "33333333-3333-4333-8333-333333333333";
const FILE_ID = "44444444-4444-4444-8444-444444444444";

/**
 * R2 stream uploads need a known length: plain `ReadableStream` bodies are
 * rejected, so streaming callers use a `FixedLengthStream` (R6 §5 decision 1
 * pipes the multipart `data` part through one of these).
 */
function textStream(text: string): ReadableStream {
  const bytes = new TextEncoder().encode(text);
  const { readable, writable } = new FixedLengthStream(bytes.length);
  void (async () => {
    const writer = writable.getWriter();
    await writer.write(bytes);
    await writer.close();
  })();
  return readable;
}

describe("storage keys", () => {
  it("builds server-generated keys", () => {
    expect(attachmentKey(CIPHER_ID, ATTACHMENT_ID)).toBe(`att/${CIPHER_ID}/${ATTACHMENT_ID}`);
    expect(sendFileKey(SEND_ID, FILE_ID)).toBe(`send/${SEND_ID}/${FILE_ID}`);
    expect(backupKey("run-20261101")).toBe("backup/run-20261101");
  });

  it("rejects non-UUID ids and unsafe backup names", () => {
    expect(() => attachmentKey("client/path", ATTACHMENT_ID)).toThrow(InvalidBlobKeyError);
    expect(() => sendFileKey(SEND_ID, "../../../etc")).toThrow(InvalidBlobKeyError);
    expect(() => backupKey("../escape")).toThrow(InvalidBlobKeyError);
    expect(() => backupKey("has space")).toThrow(InvalidBlobKeyError);
  });

  it("maps a managed key to trash exactly once", () => {
    const key = attachmentKey(CIPHER_ID, ATTACHMENT_ID);
    const deletionId = "55555555-5555-4555-8555-555555555555";
    expect(trashKeyFor(key, deletionId)).toBe(`trash/${deletionId}/${key}`);
    expect(() => trashKeyFor(`trash/${deletionId}/${key}`)).toThrow(InvalidBlobKeyError);
    expect(() => trashKeyFor("custom/path")).toThrow(InvalidBlobKeyError);
    expect(() => trashKeyFor(key, "not-a-uuid")).toThrow(InvalidBlobKeyError);
  });

  it("gives every deletion a distinct trash key", () => {
    const key = backupKey("run-repeat");
    expect(trashKeyFor(key)).not.toBe(trashKeyFor(key));
  });

  it("recognizes only builder-shaped keys", () => {
    expect(isManagedKey(attachmentKey(CIPHER_ID, ATTACHMENT_ID))).toBe(true);
    expect(isManagedKey("att/not-a-uuid/x")).toBe(false);
    expect(isManagedKey("custom/path")).toBe(false);
    expect(isManagedKey("")).toBe(false);
    const deletionId = "55555555-5555-4555-8555-555555555555";
    const key = attachmentKey(CIPHER_ID, ATTACHMENT_ID);
    expect(isManagedKey(`trash/${deletionId}/${key}`)).toBe(true);
    expect(isManagedKey(`trash/not-a-uuid/${key}`)).toBe(false);
    expect(isManagedKey(`trash/${key}`)).toBe(false);
    // The sweeper must never see a nested trash key.
    expect(isManagedKey(`trash/trash/att/${CIPHER_ID}/${ATTACHMENT_ID}`)).toBe(false);
    expect(isManagedKey(`trash/${deletionId}/trash/${deletionId}/${key}`)).toBe(false);
  });
});

describe("storage store", () => {
  it("streams put and get without buffering", async () => {
    const key = attachmentKey(CIPHER_ID, ATTACHMENT_ID);
    const body = "synthetic attachment bytes";
    await putBlob(env.BLOBS, key, textStream(body), {
      contentType: "application/octet-stream",
      sha256Hex: "deadbeef",
    });
    const got = await getBlob(env.BLOBS, key);
    expect(got).not.toBeNull();
    await expect(got?.text()).resolves.toBe(body);
    const head = await headBlob(env.BLOBS, key);
    expect(head?.size).toBe(new TextEncoder().encode(body).length);
    expect(head?.customMetadata?.sha256).toBe("deadbeef");
    await deleteBlob(env.BLOBS, key);
    await expect(getBlob(env.BLOBS, key)).resolves.toBeNull();
  });

  it("supports ranged reads", async () => {
    const key = sendFileKey(SEND_ID, FILE_ID);
    await putBlob(env.BLOBS, key, "0123456789");
    const part = await getBlob(env.BLOBS, key, { offset: 2, length: 4 });
    await expect(part?.text()).resolves.toBe("2345");
    await deleteBlob(env.BLOBS, key);
  });

  it("refuses client-chosen keys before touching R2", async () => {
    await expect(putBlob(env.BLOBS, "custom/path", "x")).rejects.toThrow(InvalidBlobKeyError);
    await expect(putBlob(env.BLOBS, "../../escape", "x")).rejects.toThrow(InvalidBlobKeyError);
    await expect(getBlob(env.BLOBS, "att/not-a-uuid/x")).rejects.toThrow(InvalidBlobKeyError);
    await expect(deleteBlob(env.BLOBS, "send/x")).rejects.toThrow(InvalidBlobKeyError);
  });

  it("moves deletes to trash with a marker", async () => {
    const key = attachmentKey(CIPHER_ID, ATTACHMENT_ID);
    await putBlob(env.BLOBS, key, "to be trashed");
    const trashKey = await moveBlobToTrash(env.BLOBS, key);
    expect(trashKey).toMatch(/^trash\/[0-9a-f-]{36}\/att\//);
    expect(isManagedKey(trashKey)).toBe(true);
    await expect(getBlob(env.BLOBS, key)).resolves.toBeNull();
    const trashed = await getBlob(env.BLOBS, trashKey);
    await expect(trashed?.text()).resolves.toBe("to be trashed");
    expect((await headBlob(env.BLOBS, trashKey))?.customMetadata?.trashedAt).toBeDefined();
    await deleteBlob(env.BLOBS, trashKey);
  });

  it("keeps both trash copies when a reused key is trashed twice", async () => {
    const key = backupKey("repeat-probe");
    await putBlob(env.BLOBS, key, "version A");
    const firstTrash = await moveBlobToTrash(env.BLOBS, key);
    await putBlob(env.BLOBS, key, "version B");
    const secondTrash = await moveBlobToTrash(env.BLOBS, key);
    expect(secondTrash).not.toBe(firstTrash);
    await expect(getBlob(env.BLOBS, firstTrash)?.then((b) => b?.text())).resolves.toBe("version A");
    await expect(getBlob(env.BLOBS, secondTrash)?.then((b) => b?.text())).resolves.toBe(
      "version B",
    );
    await deleteBlob(env.BLOBS, firstTrash);
    await deleteBlob(env.BLOBS, secondTrash);
  });

  it("throws BlobNotFoundError when trashing a missing key", async () => {
    await expect(moveBlobToTrash(env.BLOBS, backupKey("missing"))).rejects.toThrow(
      BlobNotFoundError,
    );
  });

  it("round-trips a multipart upload", async () => {
    // R2 requires every part except the last to be at least 5 MiB.
    const key = backupKey("multipart-probe");
    const session = await startMultipartUpload(env.BLOBS, key, {
      contentType: "application/octet-stream",
    });
    const first = await uploadPart(env.BLOBS, session, 1, textStream("a".repeat(5 * 1024 * 1024)));
    const second = await uploadPart(env.BLOBS, session, 2, "tail");
    const completed = await completeMultipartUpload(env.BLOBS, session, [first, second]);
    expect(completed.key).toBe(key);
    const got = await getBlob(env.BLOBS, key);
    expect(got?.size).toBe(5 * 1024 * 1024 + 4);
    await expect(got?.text()).resolves.toMatch(/a+tail$/);
    await deleteBlob(env.BLOBS, key);
  });

  it("aborts a multipart upload", async () => {
    const key = backupKey("abort-probe");
    const session = await startMultipartUpload(env.BLOBS, key);
    await uploadPart(env.BLOBS, session, 1, "orphan");
    await abortMultipartUpload(env.BLOBS, session);
    await expect(getBlob(env.BLOBS, key)).resolves.toBeNull();
  });
});
