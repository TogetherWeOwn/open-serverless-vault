// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Compile-time contracts for the offline mail value classes. This file is type-checked
 * (tsconfig includes `test`) but never executed: every `@ts-expect-error` below must keep
 * failing to compile, otherwise tsc reports the directive as unused. Synthetic data only.
 * OSV-EMAIL-002: parameter/value contracts for the offline catalogue subset.
 * OSV-EMAIL-003: inert transport type prerequisite only, not runtime no-mail behavior.
 */
import { createMailer, type MailRequest, type RenderedMail } from "../src/mail/mailer";
import { createLogTransport, type MailMessage } from "../src/mail/transports";
import { type MailValue, mailLink, mailValue } from "../src/mail/values";

export function mailTypeContracts(secret: string, n: number, rendered: RenderedMail): void {
  const email = mailValue("email", "you@example.com");
  const host = mailValue("host", "vault.example.com");
  const count = mailValue("count", 10);
  const code = mailValue("code", "123456");
  const verifyUrl = mailLink("https://vault.example.com", ["verify", "placeholder"]);

  // Positive controls: well-formed values and requests compile.
  const okRequest: MailRequest = {
    template: "EM-10",
    params: { code, accountEmail: email, validForMinutes: count, serverHost: host },
  };
  const okLink: MailRequest = {
    template: "EM-02",
    params: {
      accountEmail: email,
      serverHost: host,
      verifyUrl,
      expiryDateTime: mailValue("date", "2026-01-02T03:04:05.123Z"),
    },
  };
  const okMessage: MailMessage = {
    ...rendered,
    to: [email],
    from: email,
    headers: {},
    idempotencyKey: "k",
  };
  createLogTransport("dev", (metadata) => {
    void metadata.category;
  });
  const mailer = createMailer({
    domain: "https://vault.example.com",
    serverName: mailValue("displayName", "Example Vault"),
  });
  const result = mailer.render(okRequest);
  void [okLink, okMessage];

  // Raw strings and numbers are not mail values.
  // @ts-expect-error a raw secret-shaped string is not a branded code
  const rawCode: MailValue<"code"> = secret;
  // @ts-expect-error the brand cannot be forged by an object literal
  const forged: MailValue<"email"> = { kind: "email", value: "a@example.com" };
  // @ts-expect-error a branded email is not a branded code
  const wrongKind: MailValue<"code"> = email;
  // @ts-expect-error branded values are readonly
  email.value = "other@example.com";
  void [rawCode, forged, wrongKind];

  // Constructor argument kinds.
  // @ts-expect-error a code is a string, not a number
  mailValue("code", n);
  // @ts-expect-error a count is a number, not a string
  mailValue("count", secret);
  // @ts-expect-error urls are only built through mailLink
  mailValue("url", "https://vault.example.com/verify/x");
  // @ts-expect-error unknown kind
  mailValue("password", secret);
  // @ts-expect-error path segments are an array, not a string
  mailLink("https://vault.example.com", secret);

  // Request parameter contracts. Directives sit on the diagnostic-bearing property.
  const rawParam: MailRequest = {
    template: "EM-10",
    // @ts-expect-error raw string where a branded code belongs
    params: { code: secret, accountEmail: email, validForMinutes: count, serverHost: host },
  };
  const rawCount: MailRequest = {
    template: "EM-10",
    // @ts-expect-error raw number where a branded count belongs
    params: { code, accountEmail: email, validForMinutes: n, serverHost: host },
  };
  const wrongParam: MailRequest = {
    template: "EM-10",
    // @ts-expect-error branded email in a code slot
    params: { code: email, accountEmail: email, validForMinutes: count, serverHost: host },
  };
  const missing: MailRequest = {
    template: "EM-10",
    // @ts-expect-error missing serverHost
    params: { code, accountEmail: email, validForMinutes: count },
  };
  const extra: MailRequest = {
    template: "EM-10",
    // @ts-expect-error extra parameter
    params: { code, accountEmail: email, validForMinutes: count, serverHost: host, extra: email },
  };
  const otherTemplate: MailRequest = {
    template: "EM-08",
    // @ts-expect-error EM-08 does not take a code
    params: { code, accountEmail: email, serverHost: host },
  };
  // @ts-expect-error unknown template id
  const unknownTemplate: MailRequest = { template: "EM-17", params: {} };
  void [rawParam, rawCount, wrongParam, missing, extra, otherTemplate, unknownTemplate];

  // Context and transport contracts.
  // @ts-expect-error serverName must be a branded display name
  createMailer({ domain: "https://vault.example.com", serverName: "Raw Name" });
  // @ts-expect-error a branded email is not a branded display name
  createMailer({ domain: "https://vault.example.com", serverName: email });
  // @ts-expect-error the log transport is dev-only
  createLogTransport("prod", () => {});
  createLogTransport("dev", (metadata) => {
    // @ts-expect-error log metadata carries no recipient
    void metadata.recipient;
  });
  const rawRecipient: MailMessage = {
    ...rendered,
    // @ts-expect-error recipients are branded emails
    to: [secret],
    from: email,
    headers: {},
    idempotencyKey: "k",
  };
  void rawRecipient;
  // @ts-expect-error a render result must be narrowed before reading the message
  void result.message;
}
