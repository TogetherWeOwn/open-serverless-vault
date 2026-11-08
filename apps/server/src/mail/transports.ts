// SPDX-License-Identifier: AGPL-3.0-or-later
import { CATALOGUE } from "./catalogue";
import type { RenderedMail, TemplateId } from "./mailer";
import type { MailValue } from "./values";

export interface MailMessage extends RenderedMail {
  to: readonly [MailValue<"email">];
  from: MailValue<"email">;
  replyTo?: MailValue<"email">;
  headers: Readonly<Record<string, string>>;
  idempotencyKey: string;
}

/** Provider outcomes are a contract only; the inert implementations never accept mail. */
export type TransportResult =
  | { status: "accepted"; providerMessageId: string }
  | { status: "retryable" | "permanent"; code: string }
  | { status: "not-sent"; code: "mail-disabled" | "metadata-only" };
export interface MailTransport {
  send(message: MailMessage): Promise<TransportResult>;
  capabilities(): { maxRecipients: number; maxBytes: number; supportsIdempotency: boolean };
  healthCheck(): Promise<{ status: "disabled" | "inert" }>;
}

export function createNoneTransport(): MailTransport {
  return {
    async send() {
      return { status: "not-sent", code: "mail-disabled" };
    },
    capabilities() {
      return { maxRecipients: 1, maxBytes: 0, supportsIdempotency: false };
    },
    async healthCheck() {
      return { status: "disabled" };
    },
  };
}

export interface MailLogMetadata {
  transport: "log";
  category: TemplateId;
  status: "not-sent";
}

/** Metadata only, even with synthetic data. No recipient, body, key or error is logged. */
export function createLogTransport(
  environment: "dev",
  log: (metadata: Readonly<MailLogMetadata>) => void | Promise<void>,
): MailTransport {
  if (environment !== "dev" || typeof log !== "function") {
    throw new Error("invalid-mail-transport");
  }
  return {
    async send(message) {
      try {
        const category = message.category;
        if (typeof category !== "string" || !Object.hasOwn(CATALOGUE, category)) {
          return { status: "permanent", code: "invalid-mail-category" };
        }
        await log(Object.freeze({ transport: "log", category, status: "not-sent" }));
        return { status: "not-sent", code: "metadata-only" };
      } catch {
        // Neither message accessors nor a failing diagnostics sink may leak a cause.
        return { status: "permanent", code: "mail-diagnostics-unavailable" };
      }
    },
    capabilities() {
      return { maxRecipients: 1, maxBytes: 0, supportsIdempotency: false };
    },
    async healthCheck() {
      return { status: "inert" };
    },
  };
}
