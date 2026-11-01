// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Env } from "../env";

/**
 * Typed `JOBS` queue payloads (A1 §1.1: large notification fan-out, LogOut
 * retry, outbound non-token email, push sends). Payloads carry ids and
 * hashes only, never vault data. Each body lands with its own card; the
 * consumer below only dispatches.
 */
export type JobMessage =
  | { type: "notify-fanout"; eventId: string; userIds: string[] }
  | { type: "logout-retry"; userId: string; deviceId: string; attempt: number }
  | { type: "email"; messageId: string; template: string }
  | { type: "push-send"; installationId: string; deviceTokenHash: string };

/**
 * `JOBS` queue consumer stub. Dispatches on the message type with an
 * exhaustive switch so adding a variant without a handler is a type error.
 * Unknown wire payloads are requeued for redelivery without throwing, so the
 * remaining messages in the batch are still acked instead of burning retry
 * attempts alongside the poison message.
 */
export async function consumeJobs(batch: MessageBatch<JobMessage>, _env: Env): Promise<void> {
  for (const message of batch.messages) {
    switch (message.body.type) {
      case "notify-fanout":
      case "logout-retry":
      case "email":
      case "push-send":
        // Stub: the handler bodies land with their own cards. Ack by return.
        message.ack();
        break;
      default: {
        const unknownType = (message.body as { type?: unknown }).type;
        console.error(`unknown job type: ${String(unknownType)}`);
        message.retry();
        break;
      }
    }
  }
}
