// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic contract tests for the offline mail catalogue, value classes, renderer and the
 * inert transports. Everything here is synthetic: no real address, token or vault data.
 * OSV-EMAIL-002: offline catalogue rendering/validation subset, not full catalogue parity.
 * OSV-EMAIL-003: inert transport prerequisite only, not runtime no-mail behavior.
 *
 * The per-template schema keys, kinds, subjects, footer reasons and ordered sentence
 * markers are written out below independently of `src/mail/catalogue.ts`, so a drifted
 * catalogue fails against this table. Whole-text equality is additionally checked against
 * the catalogue bodies plus the common footer, with whitespace normalised (the renderer
 * wraps lines and joins source line breaks).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { CATALOGUE } from "../src/mail/catalogue";
import { createMailer, type MailRequest, type RenderResult } from "../src/mail/mailer";
import { createLogTransport, createNoneTransport, type MailMessage } from "../src/mail/transports";
import { mailLink, mailValue } from "../src/mail/values";

const DOMAIN = "https://vault.example.com";
const HOST = "vault.example.com";
const NAME = "Example Vault";
const ISO = "2026-01-02T03:04:05.123Z";
const D = "03:04 on 2 Jan 2026 (UTC)";
const INVALID = { ok: false, code: "invalid-mail-input" } as const;
const UNMONITORED = "Replies to this address aren't read.";
const MONITORED = "If you need help, contact whoever runs this server.";
const FOOTER_TAIL =
  "Your vault stays encrypted on this server — this email never contains your master password or anything in your vault.";

type Kind =
  | "displayName"
  | "email"
  | "host"
  | "url"
  | "date"
  | "count"
  | "code"
  | "hint"
  | "device"
  | "action";

const KIND_OF: Record<string, Kind> = {
  serverName: "displayName",
  inviterDisplayName: "displayName",
  accountEmail: "email",
  invitedEmail: "email",
  newAccountEmail: "email",
  serverHost: "host",
  verifyUrl: "url",
  inviteUrl: "url",
  deleteUrl: "url",
  code: "code",
  hintText: "hint",
  deviceTypeWord: "device",
  actionLabel: "action",
  validForMinutes: "count",
  expiryDateTime: "date",
  signInDateTime: "date",
  changeDateTime: "date",
  recoveryDateTime: "date",
  removalDateTime: "date",
  attemptDateTime: "date",
  sentDateTime: "date",
};

interface Expected {
  subject: string;
  keys: string[];
  reason: string;
  link?: { param: string; label: string };
  /** Ordered, whitespace-normalised sentences; the first is the heading. */
  markers: string[];
}

const URL_VERIFY = "https://vault.example.com/verify/sample-token-01";
const URL_INVITE = "https://vault.example.com/accept/sample-token-02";
const URL_DELETE = "https://vault.example.com/delete/sample-token-03";

const EXPECTED: Record<string, Expected> = {
  "EM-01": {
    subject: "Verify your email address",
    keys: ["accountEmail", "serverHost", "verifyUrl", "expiryDateTime", "validForMinutes"],
    reason: "you asked to verify this email address",
    link: { param: "verifyUrl", label: "Verify my email address" },
    markers: [
      "Verify your email address",
      "You asked to create a vault account for you@example.com on vault.example.com.",
      "Open this link to verify it's your address and finish creating your account:",
      URL_VERIFY,
      `This link works once, for the next 30 minutes (until ${D}).`,
      "Asking for a new one stops this one working.",
      "If you didn't ask to create an account, ignore this email — no account has been created and the link simply stops working.",
    ],
  },
  "EM-02": {
    subject: "Verify your email address",
    keys: ["accountEmail", "serverHost", "verifyUrl", "expiryDateTime"],
    reason: "we need to confirm this is your account's address",
    link: { param: "verifyUrl", label: "Verify my email address" },
    markers: [
      "Verify your email address",
      "We need to confirm that you@example.com is the address for your vault account on vault.example.com. Open this link to verify it:",
      URL_VERIFY,
      `This link works once and stops working at ${D}.`,
      "Asking for a new one stops this one working.",
      "If you didn't ask for this, ignore this email — nothing about your account changes unless the link is opened.",
    ],
  },
  "EM-03": {
    subject: "Your code to change your email address",
    keys: ["code", "serverHost", "validForMinutes"],
    reason: "you asked to change your account's email address",
    markers: [
      "Confirm your new email address",
      "You asked to change the email address on your vault account on vault.example.com to this address. Enter this code where you asked for the change:",
      "123456",
      "It works for 15 minutes and can be used once. Don't share it — anyone with this code can confirm the change.",
      "If you didn't ask to change an account's address to yours, ignore this email. Nothing changes unless this code is entered.",
    ],
  },
  "EM-04": {
    subject: "Your vault email address was changed",
    keys: ["newAccountEmail", "changeDateTime", "serverHost"],
    reason: "your account's email address was changed",
    markers: [
      "Your email address was changed",
      `The email address for your vault account on vault.example.com was changed from this address to new-address@example.com at ${D}.`,
      "From now on, sign-in codes and account notices go to the new address. Your master password and everything in your vault are unchanged.",
      "If you didn't make this change, your account may not be safe: sign in on vault.example.com, change your master password, and check the address shown in your account settings. If you can't sign in, contact whoever runs this server.",
    ],
  },
  "EM-05": {
    subject: "Alex Example invited you to Example Vault",
    keys: [
      "invitedEmail",
      "inviterDisplayName",
      "serverName",
      "serverHost",
      "inviteUrl",
      "expiryDateTime",
    ],
    reason: "you were invited to this server",
    link: { param: "inviteUrl", label: "Accept the invitation" },
    markers: [
      "You've been invited",
      "Hello invitee@example.com,",
      "Alex Example invited you to Example Vault (vault.example.com), a vault for your passwords and other private items. Open this link to accept the invitation and create your account:",
      URL_INVITE,
      `This link is only for invitee@example.com, works once, and stops working at ${D}. Don't forward it — whoever opens it first can use it.`,
      "If you weren't expecting an invitation, ignore this email. No account has been created.",
      "Your vault contents will be encrypted with a master password you choose when you accept. Nobody who runs this server can read them or reset that password for you, so choose one you can remember or keep somewhere safe.",
    ],
  },
  "EM-06": {
    subject: "A new device signed in to your vault",
    keys: ["deviceTypeWord", "accountEmail", "signInDateTime", "serverHost"],
    reason: "a new device signed in to your account",
    markers: [
      "A new device signed in",
      `A browser signed in to your vault account (you@example.com) on vault.example.com for the first time at ${D}.`,
      "If this was you — a new phone, browser or app — there's nothing to do.",
      "If this wasn't you, someone has signed in as you. Act now: sign in on vault.example.com, change your master password, and sign out your other devices from your account settings. Changing your master password signs out every device, including this new one.",
    ],
  },
  "EM-07": {
    subject: "Your password hint",
    keys: ["hintText", "accountEmail", "serverHost"],
    reason: "you asked for your password hint",
    markers: [
      "Your password hint",
      "You asked for the password hint for your vault account (you@example.com) on vault.example.com. The hint you wrote when you set your master password is:",
      "Remember the lake and the dog",
      "The hint is all we can send: your master password itself isn't stored anywhere we can read, and nobody who runs this server can reset it for you.",
      "If you didn't ask for your hint, anyone can request this email, but it is only ever sent to this address — nothing has changed on your account. Keep this email private, or delete it once it has done its job: a hint helps whoever reads it guess your master password.",
    ],
  },
  "EM-08": {
    subject: "Your password hint",
    keys: ["accountEmail", "serverHost"],
    reason: "you asked for your password hint",
    markers: [
      "Your password hint",
      "You asked for the password hint for your vault account (you@example.com) on vault.example.com. No hint was set for this account.",
      "Your master password isn't stored anywhere we can read, and nobody who runs this server can reset it for you. If it comes back to you, you can add a hint in your account settings — somewhere only helpful to you, since a hint also helps anyone it is shown to.",
      "If you didn't ask for this, anyone can request this email, but it is only ever sent to this address — nothing has changed on your account.",
    ],
  },
  "EM-09": {
    subject: "Delete your vault account",
    keys: ["accountEmail", "deleteUrl", "expiryDateTime", "serverHost"],
    reason: "you asked to delete your account",
    link: { param: "deleteUrl", label: "Go to the deletion page" },
    markers: [
      "Delete your account",
      "You asked to delete the vault account for you@example.com on vault.example.com. Open this link to go to the deletion page:",
      URL_DELETE,
      `This link works once and stops working at ${D}.`,
      "Deleting is permanent. Your vault and everything in it are erased, and nobody — including whoever runs this server — can bring them back. This link doesn't recover your account or reset your master password; there is no way to do either. After deleting, you can create a new, empty account with the same address.",
      "If you didn't ask to delete your account, ignore this email. Your account is unchanged, and nothing is deleted unless the link's deletion page is completed.",
    ],
  },
  "EM-10": {
    subject: "Your sign-in code",
    keys: ["code", "accountEmail", "validForMinutes", "serverHost"],
    reason: "you're signing in with an email code",
    markers: [
      "Your sign-in code",
      "You're signing in to your vault account (you@example.com) on vault.example.com. Enter this code to finish signing in:",
      "123456",
      "It works for 10 minutes and can be used once. Asking for a new code stops this one working. Don't share it — nobody from this server will ever ask you for it anywhere but the sign-in screen you're already on.",
      "If you aren't signing in right now, someone may know your master password: this code is only sent after the password step succeeds. Don't enter it anywhere. When you can, sign in yourself, change your master password, and check your signed-in devices.",
    ],
  },
  "EM-11": {
    subject: "Your set-up code for email sign-in",
    keys: ["code", "accountEmail", "validForMinutes", "serverHost"],
    reason: "you're setting up email as a second step",
    markers: [
      "Set up email as your second step",
      "You're setting up email codes as a second step for your vault account (you@example.com) on vault.example.com. Enter this code where you asked for it:",
      "123456",
      "It works for 10 minutes and can be used once. This code only proves you can read this inbox — it can't sign anyone in.",
      "If you aren't setting up a second step, this code was asked for from inside a signed-in session. Don't enter it. Sign in, check your signed-in devices, and sign out anywhere you don't recognise.",
    ],
  },
  "EM-12": {
    subject: "Your confirmation code",
    keys: ["code", "accountEmail", "validForMinutes", "actionLabel", "serverHost"],
    reason: "you asked to confirm it's you",
    markers: [
      "Confirm it's you",
      "You asked to turn off your second step on your vault account (you@example.com) on vault.example.com. Enter this code to confirm it's you:",
      "123456",
      "It works for 10 minutes and can be used once, for that one action only. Don't share it.",
      "If you didn't ask to turn off your second step, don't enter this code — nothing changes without it. Sign in and check your signed-in devices.",
    ],
  },
  "EM-13": {
    subject: "Your second step was reset",
    keys: ["accountEmail", "recoveryDateTime", "serverHost"],
    reason: "your recovery code was used",
    markers: [
      "Your second step was reset",
      `Your recovery code was used to sign in to your vault account (you@example.com) on vault.example.com at ${D}. That means:`,
      "- every second-step method on your account has been removed, and that recovery code won't work again; - your other devices and browsers have been signed out; - browsers set to skip the second step won't any more.",
      "Your master password and everything in your vault are unchanged.",
      "To protect your account again, sign in and set up a new second step — you'll be given a new recovery code when you do.",
      "If you didn't use your recovery code, someone signed in with your master password and your recovery code. Sign in if you can, change your master password straight away, then set up a new second step. If you can't sign in, contact whoever runs this server.",
    ],
  },
  "EM-14": {
    subject: "Your second step was removed",
    keys: ["serverName", "serverHost", "accountEmail", "removalDateTime"],
    reason: "your second step was removed",
    markers: [
      "Your second step was removed",
      `An administrator of Example Vault (vault.example.com) removed the second step from your vault account (you@example.com) at ${D}. Every second-step method is now off, your recovery code no longer works, and your other sign-ins have been ended. Your master password and everything in your vault are unchanged.`,
      "This is usually done to help someone who has lost their second step. To protect your account again, sign in and set up a new second step — you'll be given a new recovery code when you do.",
      "If you didn't ask an administrator for help and don't know why this happened, contact whoever runs this server and, in the meantime, change your master password after signing in.",
    ],
  },
  "EM-15": {
    subject: "A sign-in to your vault wasn't finished",
    keys: ["attemptDateTime", "accountEmail", "serverHost"],
    reason: "a sign-in to your account wasn't finished",
    markers: [
      "A sign-in wasn't finished",
      `At ${D}, the password step for your vault account (you@example.com) on vault.example.com succeeded, but the second step was never finished, so nobody signed in.`,
      "If this was you — you signed in and got interrupted, or couldn't get to your second step — nothing is wrong and there's nothing to do. Your second step did its job.",
      "If this wasn't you, someone may know your master password and was stopped by your second step. When you can, sign in, change your master password, and check your signed-in devices.",
    ],
  },
  "EM-16": {
    subject: "Test email from Example Vault",
    keys: ["serverName", "serverHost", "sentDateTime"],
    reason: "you sent a test email",
    markers: [
      "Test email",
      `This test was sent from Example Vault (vault.example.com) at ${D} to check that email sending is set up correctly.`,
      "If you're reading this in the inbox you sent it to, the test worked. There's nothing to do, and this email isn't about any account.",
    ],
  },
};

const IDS = Object.keys(EXPECTED);
const COUNT_FOR: Record<string, number> = { "EM-01": 30, "EM-03": 15 };

interface CatalogueEntry {
  subject: string;
  body: string;
  reason: string;
  params: Record<string, string>;
  link?: { param: string; label: string };
}
const entries = CATALOGUE as unknown as Record<string, CatalogueEntry>;

// ---------------------------------------------------------------- helpers

function norm(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function unesc(value: string): string {
  return value
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
}

function htmlText(html: string): string {
  return norm(
    unesc(
      html
        .replace(/<title>.*?<\/title>/, "")
        .replace(/<div hidden aria-hidden="true">.*?<\/div>/s, "")
        .replace(/<[^>]*>/g, " "),
    ),
  );
}

function tagNames(html: string): string[] {
  return [...html.matchAll(/<\/?([a-zA-Z][a-zA-Z0-9]*)/g)].map((match) =>
    (match[1] ?? "").toLowerCase(),
  );
}

const ALLOWED_TAGS = new Set([
  "html",
  "head",
  "meta",
  "title",
  "body",
  "div",
  "h1",
  "p",
  "a",
  "br",
  "footer",
]);

function expectOrdered(haystack: string, markers: readonly string[]): void {
  let position = 0;
  for (const marker of markers) {
    const index = haystack.indexOf(marker, position);
    expect(index, `marker not found in order: ${marker}`).toBeGreaterThanOrEqual(0);
    position = index + marker.length;
  }
}

function pool(): Record<string, unknown> {
  const date = mailValue("date", ISO);
  return {
    accountEmail: mailValue("email", "you@example.com"),
    invitedEmail: mailValue("email", "invitee@example.com"),
    newAccountEmail: mailValue("email", "new-address@example.com"),
    serverHost: mailValue("host", HOST),
    serverName: mailValue("displayName", NAME),
    inviterDisplayName: mailValue("displayName", "Alex Example"),
    verifyUrl: mailLink(DOMAIN, ["verify", "sample-token-01"]),
    inviteUrl: mailLink(DOMAIN, ["accept", "sample-token-02"]),
    deleteUrl: mailLink(DOMAIN, ["delete", "sample-token-03"]),
    code: mailValue("code", "123456"),
    hintText: mailValue("hint", "Remember the lake\nand the dog"),
    deviceTypeWord: mailValue("device", "browser"),
    actionLabel: mailValue("action", "turn off your second step"),
    expiryDateTime: date,
    signInDateTime: date,
    changeDateTime: date,
    recoveryDateTime: date,
    removalDateTime: date,
    attemptDateTime: date,
    sentDateTime: date,
    validForMinutes: mailValue("count", 10),
  };
}

type Params = Record<string, unknown>;

function build(
  id: string,
  over: Params = {},
  omit: string[] = [],
): { template: string; params: Params } {
  const all: Params = {
    ...pool(),
    validForMinutes: mailValue("count", COUNT_FOR[id] ?? 10),
    ...over,
  };
  const params: Params = {};
  for (const key of EXPECTED[id]?.keys ?? []) {
    if (!omit.includes(key)) params[key] = all[key];
  }
  for (const key of Object.keys(over))
    if (!(key in params) && !omit.includes(key)) params[key] = over[key];
  return { template: id, params };
}

const mailer = createMailer({ domain: DOMAIN, serverName: mailValue("displayName", NAME) });

function go(request: unknown, m = mailer): RenderResult {
  return m.render(request as MailRequest);
}

function message(result: RenderResult) {
  if (!result.ok) throw new Error("expected a rendered message");
  return result.message;
}

function shown(id: string): Record<string, string> {
  const display: Record<string, string> = { serverName: NAME, serverHost: HOST };
  for (const [key, value] of Object.entries(build(id).params)) {
    const v = value as { kind: string; value: unknown };
    display[key] = v.kind === "date" ? D : String(v.value);
  }
  return display;
}

function expectedFull(id: string, reply = UNMONITORED): string {
  const entry = entries[id] as CatalogueEntry;
  const display = shown(id);
  const interpolate = (source: string): string =>
    source.replace(/〈(\w+)〉/g, (_, key: string) => display[key] ?? "UNRESOLVED");
  return norm(
    [
      ...entry.body.split("\n\n").map(interpolate),
      "--",
      `Sent by ${NAME} (${HOST}) because ${EXPECTED[id]?.reason}.`,
      `This is an automated message. ${reply}`,
      FOOTER_TAIL,
    ].join(" "),
  );
}

function thrown(fn: () => unknown): Error {
  try {
    fn();
  } catch (error) {
    return error as Error;
  }
  throw new Error("expected a throw");
}

afterEach(() => {
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------- catalogue

describe("catalogue schema", () => {
  it("contains exactly EM-01..EM-16 in order", () => {
    expect(Object.keys(CATALOGUE)).toEqual(
      Array.from({ length: 16 }, (_, i) => `EM-${String(i + 1).padStart(2, "0")}`),
    );
  });

  for (const id of IDS) {
    it(`${id} has the independent subject, reason, parameter keys, kinds and link`, () => {
      const entry = entries[id] as CatalogueEntry;
      const expected = EXPECTED[id] as Expected;
      expect(entry.subject).toBe(
        id === "EM-05"
          ? "〈inviterDisplayName〉 invited you to 〈serverName〉"
          : id === "EM-16"
            ? "Test email from 〈serverName〉"
            : expected.subject,
      );
      expect(entry.reason).toBe(expected.reason);
      expect(Object.keys(entry.params).sort()).toEqual([...expected.keys].sort());
      for (const [name, kind] of Object.entries(entry.params))
        expect(kind, name).toBe(KIND_OF[name]);
      expect(entry.link).toEqual(expected.link);
      expect(Object.keys(entry).sort()).toEqual(
        expected.link
          ? ["body", "link", "params", "reason", "subject"]
          : ["body", "params", "reason", "subject"],
      );
    });
  }

  it("keeps no unlisted placeholder in any body or subject", () => {
    for (const id of IDS) {
      const entry = entries[id] as CatalogueEntry;
      const used = new Set(
        [...`${entry.subject}\n${entry.body}`.matchAll(/〈(\w+)〉/g)].map(
          (match) => match[1] as string,
        ),
      );
      for (const name of used) {
        expect(
          Object.keys(entry.params).concat(["serverName", "serverHost"]),
          `${id}:${name}`,
        ).toContain(name);
      }
      for (const name of Object.keys(entry.params)) {
        if (name === "serverName" || name === "serverHost") continue;
        expect(used.has(name), `${id}:${name} unused`).toBe(true);
      }
    }
  });
});

// ---------------------------------------------------------------- rendering

describe("render: subjects, copy and sentence order", () => {
  for (const id of IDS) {
    it(`${id} renders the canonical copy, subject, footer and html`, () => {
      const expected = EXPECTED[id] as Expected;
      const mail = message(go(build(id)));
      expect(mail.category).toBe(id);
      expect(mail.copyStatus).toBe("S4-pending");
      expect(mail.fromName).toBe(NAME);
      expect(mail.subject).toBe(expected.subject);

      const text = norm(mail.text);
      expect(text).toBe(expectedFull(id));
      expectOrdered(text, [
        ...expected.markers,
        "--",
        `Sent by ${NAME} (${HOST}) because ${expected.reason}.`,
        "This is an automated message.",
        FOOTER_TAIL,
      ]);

      // text shape: heading first, a blank line, the `--` separator, short lines, URL alone.
      expect(mail.text.startsWith(`${expected.markers[0]}\n\n`)).toBe(true);
      expect(mail.text).toContain("\n\n--\n\n");
      for (const line of mail.text.split("\n")) {
        expect(line.startsWith("https://") || line.length <= 78, line).toBe(true);
      }

      // html: same sentences in the same order, one h1, only allowed tags.
      const html = mail.html;
      expect(html).toContain('<html lang="en">');
      expect(html.match(/<h1>/g)).toHaveLength(1);
      expect(html).toContain(`<h1>${esc(expected.markers[0] as string)}</h1>`);
      expect(html).toContain(`<title>${esc(expected.subject)}</title>`);
      for (const name of tagNames(html)) expect(ALLOWED_TAGS.has(name), name).toBe(true);
      expect(html).not.toMatch(/<(img|script|style|link|iframe|svg|table)/i);
      expect(html).not.toMatch(/\bsrc=/i);

      // The catalogue's `--` separator belongs to text/plain, not the HTML footer.
      let expectedHtmlText = expectedFull(id).replace(" -- Sent by ", " Sent by ");
      if (expected.link) {
        const url = shown(id)[expected.link.param] as string;
        expectedHtmlText = expectedHtmlText.replace(
          url,
          `${expected.link.label} Or copy this address into your browser: ${url}`,
        );
        expect(mail.text.split("\n")).toContain(url);
        expect(html).toContain(`<a href="${esc(url)}">${esc(expected.link.label)}</a>`);
        expect(html).toContain("<p>Or copy this address into your browser:</p>");
        expect(html).toContain(`<p>${esc(url)}</p>`);
        expect(html.match(/<a /g)).toHaveLength(1);
      } else {
        expect(html).not.toContain("<a ");
        expect(html).not.toContain("https://");
      }
      expect(htmlText(html)).toBe(expectedHtmlText);
    });
  }

  it("renders deterministically", () => {
    for (const id of IDS) expect(go(build(id))).toStrictEqual(go(build(id)));
  });
});

describe("render: footer variants", () => {
  it("defaults to the unmonitored reply line and honours the monitored one", () => {
    const monitored = createMailer({
      domain: DOMAIN,
      serverName: mailValue("displayName", NAME),
      replyMonitored: true,
    });
    const explicitOff = createMailer({
      domain: DOMAIN,
      serverName: mailValue("displayName", NAME),
      replyMonitored: false,
    });
    for (const id of IDS) {
      const off = message(go(build(id)));
      expect(norm(off.text)).toContain(UNMONITORED);
      expect(norm(off.text)).not.toContain(MONITORED);
      expect(htmlText(off.html)).toContain(UNMONITORED);
      expect(off.html).toContain(esc(`This is an automated message. ${UNMONITORED}`));
      expect(message(go(build(id), explicitOff))).toStrictEqual(off);

      const on = message(go(build(id), monitored));
      expect(norm(on.text)).toBe(expectedFull(id, MONITORED));
      expect(norm(on.text)).not.toContain(UNMONITORED);
      expect(htmlText(on.html)).toContain(MONITORED);
      expect(on.html).not.toContain("aren&#39;t read");
    }
  });
});

describe("render: perturbed counts and dates", () => {
  it("states the configured minutes, never a fixed number", () => {
    for (const id of ["EM-03", "EM-10", "EM-11", "EM-12"]) {
      const text = norm(message(go(build(id, { validForMinutes: mailValue("count", 7) }))).text);
      expect(text, id).toContain("It works for 7 minutes and can be used once");
      expect(text, id).not.toMatch(/\b(10|15) minutes/);
    }
    const em01 = norm(
      message(go(build("EM-01", { validForMinutes: mailValue("count", 45) }))).text,
    );
    expect(em01).toContain(`for the next 45 minutes (until ${D}).`);
    expect(em01).not.toContain("30 minutes");
  });

  it("formats dates as 24-hour UTC with a month name and no seconds", () => {
    const cases: Array<[string, string]> = [
      ["2026-03-09T00:05:00.000Z", "00:05 on 9 Mar 2026 (UTC)"],
      ["2026-12-31T23:59:59.999Z", "23:59 on 31 Dec 2026 (UTC)"],
      ["2024-02-29T12:00:00.000Z", "12:00 on 29 Feb 2024 (UTC)"],
      ["2026-07-04T09:30:00.000Z", "09:30 on 4 Jul 2026 (UTC)"],
    ];
    for (const [iso, shownDate] of cases) {
      const mail = message(go(build("EM-02", { expiryDateTime: mailValue("date", iso) })));
      expect(norm(mail.text)).toContain(`stops working at ${shownDate}.`);
      expect(htmlText(mail.html)).toContain(`stops working at ${shownDate}.`);
      expect(mail.text).not.toContain(iso);
      expect(mail.html).not.toContain(iso);
    }
  });
});

describe("render: hint line breaks", () => {
  it("keeps hint line breaks in text and as <br> in html", () => {
    const mail = message(go(build("EM-07")));
    expect(mail.text).toContain("Remember the lake\nand the dog");
    expect(mail.html).toContain("<p>Remember the lake<br>and the dog</p>");
    const crlf = message(
      go(build("EM-07", { hintText: mailValue("hint", "first\r\nsecond\nthird") })),
    );
    expect(crlf.html).toContain("<p>first<br>second<br>third</p>");
    expect(crlf.html).not.toContain("\r");
  });

  it("escapes markup in a multi-line hint and keeps its breaks", () => {
    const mail = message(go(build("EM-07", { hintText: mailValue("hint", "<b>x</b>\n<i>y</i>") })));
    expect(mail.html).toContain("<p>&lt;b&gt;x&lt;/b&gt;<br>&lt;i&gt;y&lt;/i&gt;</p>");
    expect(tagNames(mail.html).filter((name) => name === "b" || name === "i")).toEqual([]);
  });
});

describe("render: invite subject fallback and header safety", () => {
  it("uses the catalogue's subject-only fallback when the inviter name is empty", () => {
    // Catalogue §5 EM-05 prescribes an empty-name subject fallback, not new body copy.
    const empty = message(go(build("EM-05", { inviterDisplayName: mailValue("displayName", "") })));
    expect(empty.subject).toBe("You've been invited to Example Vault");
    expect(norm(empty.text)).toContain(
      `Hello invitee@example.com, invited you to ${NAME} (${HOST}), a vault`,
    );
    expect(empty.html).toContain(
      `<p> invited you to ${NAME} (${HOST}), a vault for your passwords`,
    );
    const separators = message(
      go(build("EM-05", { inviterDisplayName: mailValue("displayName", "\r\n") })),
    );
    expect(separators).toStrictEqual(empty);
  });

  it("falls back to the host when no server name is configured", () => {
    const bare = createMailer({ domain: DOMAIN });
    const mail = message(go(build("EM-05", { serverName: mailValue("displayName", HOST) }), bare));
    expect(mail.fromName).toBe(HOST);
    expect(mail.subject).toBe(`Alex Example invited you to ${HOST}`);
    expect(norm(mail.text)).toContain(
      `Sent by ${HOST} (${HOST}) because you were invited to this server.`,
    );
    // a configured-name mismatch is refused
    expect(go(build("EM-05"), bare)).toStrictEqual(INVALID);
  });

  it("uses the host consistently when the configured server name normalizes to empty", () => {
    const bare = createMailer({ domain: DOMAIN });
    for (const payload of [
      "",
      "\r\n",
      String.fromCharCode(8232, 8233),
      String.fromCharCode(13, 10, 8232, 8233),
    ]) {
      const value = mailValue("displayName", payload);
      const named = createMailer({ domain: DOMAIN, serverName: value });
      for (const id of ["EM-05", "EM-14", "EM-16"]) {
        const canonical = message(
          go(build(id, { serverName: mailValue("displayName", HOST) }), bare),
        );
        const mail = message(go(build(id, { serverName: value }), named));
        expect(mail, `${id}: ${JSON.stringify(payload)}`).toStrictEqual(canonical);
        expect(mail.fromName).toBe(HOST);
        expect(norm(mail.text)).toContain(`Sent by ${HOST} (${HOST}) because`);
        expect(htmlText(mail.html)).toContain(`Sent by ${HOST} (${HOST}) because`);
        expect(go(build(id, { serverName: mailValue("displayName", HOST) }), named)).toStrictEqual({
          ok: true,
          message: canonical,
        });
        expect(go(build(id), named)).toStrictEqual(INVALID);
        expect(go(build(id, { serverName: value }))).toStrictEqual(INVALID);
      }
      const notice = message(go(build("EM-06"), named));
      expect(notice).toStrictEqual(message(go(build("EM-06"), bare)));
    }
  });

  const BREAKS = [
    "Alex\r\nBcc: attacker@example.com",
    "Alex\nSubject: injected",
    "Alex\rX-Header: 1",
    "Alex\u2028X",
    "Alex\u2029X",
    "\r\n",
  ];

  it("never lets CR, LF or line separators reach a subject or from-name", () => {
    for (const payload of BREAKS) {
      const invite = message(
        go(build("EM-05", { inviterDisplayName: mailValue("displayName", payload) })),
      );
      expect(invite.subject, JSON.stringify(payload)).not.toMatch(/[\r\n\u2028\u2029]/);
      expect(invite.text).not.toContain("\r");

      const named = createMailer({ domain: DOMAIN, serverName: mailValue("displayName", payload) });
      const test = message(
        go(build("EM-16", { serverName: mailValue("displayName", payload) }), named),
      );
      expect(test.subject, JSON.stringify(payload)).not.toMatch(/[\r\n\u2028\u2029]/);
      expect(test.fromName).not.toMatch(/[\r\n\u2028\u2029]/);
      expect(test.html.match(/<title>(.*?)<\/title>/)?.[1]).not.toMatch(/[\r\n\u2028\u2029]/);
    }
  });
});

// ---------------------------------------------------------------- escaping

describe("escaping every string slot", () => {
  const PAYLOADS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "' onmouseover='alert(1)",
    "javascript:alert(1)",
    "&lt;b&gt;&amp;",
    "</p><h1>x</h1><a href=//evil.example>x</a>",
    "{{constructor}} ${process.env} 〈code〉",
  ];

  for (const id of IDS) {
    for (const key of EXPECTED[id]?.keys ?? []) {
      const kind = KIND_OF[key];
      if (kind !== "displayName" && kind !== "hint") continue;
      it(`${id}.${key} accepts hostile text but only ever renders it escaped`, () => {
        const links = EXPECTED[id]?.link ? 1 : 0;
        for (const payload of PAYLOADS) {
          const value = mailValue(kind, payload);
          const m =
            key === "serverName"
              ? createMailer({ domain: DOMAIN, serverName: mailValue("displayName", payload) })
              : mailer;
          const mail = message(go(build(id, { [key]: value }), m));
          expect(mail.html, payload).toContain(esc(payload));
          expect(norm(mail.text), payload).toContain(norm(payload));
          expect(
            tagNames(mail.html).every((name) => ALLOWED_TAGS.has(name)),
            payload,
          ).toBe(true);
          expect(mail.html.match(/<h1>/g), payload).toHaveLength(1);
          expect(mail.html.match(/<a /g)?.length ?? 0, payload).toBe(links);
          expect(mail.html).not.toMatch(/<(script|img|svg|iframe|style)/i);
          expect(mail.html.match(/<p>/g)?.length).toBe(mail.html.match(/<\/p>/g)?.length);
        }
      });
    }
  }
});

describe("constrained string slot injection canaries", () => {
  it("rejects hostile markup, URL and header content in every constrained slot", () => {
    const attacks = [
      '"><script>INJECTION-CANARY</script>',
      "javascript:INJECTION-CANARY",
      "x\r\nBcc: INJECTION-CANARY@example.com",
    ];
    for (const id of IDS) {
      for (const key of EXPECTED[id]?.keys ?? []) {
        const kind = KIND_OF[key];
        if (kind === "displayName" || kind === "hint" || kind === "count") continue;
        for (const value of attacks) {
          expect(go(build(id, { [key]: { kind, value } })), `${id}.${key}`).toStrictEqual(INVALID);
        }
        if (kind === "email") {
          const mail = message(
            go(build(id, { [key]: mailValue("email", "o'hara&sample@example.com") })),
          );
          expect(mail.html).toContain("o&#39;hara&amp;sample@example.com");
          expect(mail.text).toContain("o'hara&sample@example.com");
        }
      }
    }
  });
});

describe("values: rejection of invalid input", () => {
  const BAD: Array<[Kind, unknown]> = [
    ["email", "a@b"],
    ["email", "a b@example.com"],
    ["email", "a@example.com\r\nBcc: x@example.com"],
    ["email", "<a@example.com>"],
    ["email", ""],
    ["email", "a@@example.com"],
    ["email", '"a"@example.com'],
    ["email", 5],
    ["date", "2026-01-02"],
    ["date", "2026-02-30T00:00:00.000Z"],
    ["date", "2026-01-02T03:04:05Z"],
    ["date", "2026-01-02T03:04:05.123+01:00"],
    ["date", "<script>"],
    ["date", ""],
    ["device", "tablet"],
    ["device", "<img src=x>"],
    ["device", "browser\r\nBcc: x"],
    ["action", "delete everything"],
    ["action", "turn off your second step\r\n"],
    ["code", "12a456"],
    ["code", ""],
    ["code", "1 2"],
    ["code", "123456\r\n"],
    ["code", "<b>1</b>"],
    ["host", "vault.example.com/path"],
    ["host", "user@vault.example.com"],
    ["host", "VAULT.example.com"],
    ["host", ""],
    ["host", "vault.example.com\r\nX: y"],
    ["host", "vault.example.com?x=1"],
    ["count", 0],
    ["count", -1],
    ["count", 1.5],
    ["count", Number.NaN],
    ["count", "10"],
    ["count", Number.MAX_SAFE_INTEGER + 2],
    ["displayName", 5],
    ["displayName", "bad\u0000name"],
    ["hint", "x\u0007y"],
    ["hint", {}],
  ];

  it("throws a static error without cause for each invalid value", () => {
    for (const [kind, value] of BAD) {
      const error = thrown(() => mailValue(kind as never, value as never));
      expect(error.message, `${kind}:${String(value)}`).toBe("invalid-mail-input");
      expect(error.cause).toBeUndefined();
    }
  });

  it("accepts display text and hints with line breaks, and an empty display name", () => {
    expect(() => mailValue("displayName", "")).not.toThrow();
    expect(() => mailValue("displayName", "A\r\nB")).not.toThrow();
    expect(() => mailValue("hint", "a\nb\r\nc")).not.toThrow();
  });

  it("builds frozen branded values", () => {
    const value = mailValue("email", "you@example.com");
    expect(Object.isFrozen(value)).toBe(true);
    expect(value).toStrictEqual({ kind: "email", value: "you@example.com" });
  });
});

describe("values: links", () => {
  it("encodes caller-supplied segments and query values", () => {
    expect(mailLink(DOMAIN, ["verify", "a b/../c"]).value).toBe(
      "https://vault.example.com/verify/a%20b%2F..%2Fc",
    );
    expect(mailLink("https://vault.example.com/base/", ["verify", "tok"]).value).toBe(
      "https://vault.example.com/base/verify/tok",
    );
    const withQuery = mailLink(DOMAIN, ["verify", "tok"], { a: "1", b: 'x"y&z=<q>' }).value;
    expect(withQuery).toBe("https://vault.example.com/verify/tok?a=1&b=x%22y%26z%3D%3Cq%3E");
  });

  const BAD_LINKS: Array<[string, readonly string[]]> = [
    ["http://vault.example.com", ["a"]],
    ["https://user:pw@vault.example.com", ["a"]],
    ["https://vault.example.com?x=1", ["a"]],
    ["https://vault.example.com#frag", ["a"]],
    ["not a url", ["a"]],
    ["https://vault.example.com\r\n", ["a"]],
    ["https://vault.example.com", []],
    ["https://vault.example.com", [""]],
    ["https://vault.example.com", ["."]],
    ["https://vault.example.com", [".."]],
    ["https://vault.example.com", ["\ud800"]],
  ];

  it("rejects unsafe domains and path segments with a static error", () => {
    for (const [domain, segments] of BAD_LINKS) {
      const error = thrown(() => mailLink(domain, segments));
      expect(error.message, domain).toBe("invalid-mail-input");
      expect(error.cause).toBeUndefined();
    }
  });

  it("escapes urls in attribute and text context", () => {
    const url = mailLink(DOMAIN, ["verify", '"><script>alert(1)</script>'], { a: "1", b: "2" });
    const mail = message(go(build("EM-02", { verifyUrl: url })));
    const href = /<a href="([^"]*)">/.exec(mail.html)?.[1] ?? "";
    expect(unesc(href)).toBe(url.value);
    expect(href).toContain("&amp;b=2");
    expect(mail.html).not.toContain("<script");
    expect(tagNames(mail.html).every((name) => ALLOWED_TAGS.has(name))).toBe(true);
    expect(mail.text.split("\n")).toContain(url.value);
  });

  it("re-encodes a forged url value that carries markup or quotes", () => {
    const forged = { kind: "url", value: 'https://vault.example.com/verify/"><script>x' };
    const mail = message(go(build("EM-02", { verifyUrl: forged })));
    expect(mail.html).not.toContain("<script");
    expect(mail.html).not.toMatch(/href="[^"]*"[^>]*"/);
    expect(mail.text).not.toContain("<script");
  });
});

// ---------------------------------------------------------------- invalid requests

describe("render: rejects invalid requests with a static result", () => {
  const valid = () => build("EM-10");

  it("rejects missing, extra, unknown and mis-shaped parameters", () => {
    for (const id of IDS) {
      for (const key of EXPECTED[id]?.keys ?? []) {
        expect(go(build(id, {}, [key])), `${id} missing ${key}`).toStrictEqual(INVALID);
      }
      expect(go(build(id, { extra: mailValue("code", "1") })), `${id} extra`).toStrictEqual(
        INVALID,
      );
      expect(go({ ...build(id), extra: 1 }), `${id} extra top-level key`).toStrictEqual(INVALID);
      expect(go({ template: id }), `${id} no params`).toStrictEqual(INVALID);
      expect(go({ params: build(id).params }), `${id} no template`).toStrictEqual(INVALID);
    }
  });

  it("rejects hidden unknown fields on requests, params, values and context", () => {
    const withHidden = <T extends object>(value: T): T => {
      Object.defineProperty(value, "unexpected", { value: "HIDDEN-SECRET" });
      return value;
    };
    expect(go(withHidden(build("EM-10")))).toStrictEqual(INVALID);
    const request = build("EM-10");
    withHidden(request.params);
    expect(go(request)).toStrictEqual(INVALID);
    expect(
      go(build("EM-10", { code: withHidden({ kind: "code", value: "123456" }) })),
    ).toStrictEqual(INVALID);
    expect(thrown(() => createMailer(withHidden({ domain: DOMAIN }))).message).toBe(
      "invalid-mail-input",
    );
  });

  it("rejects unknown templates and non-object requests", () => {
    for (const template of [
      "EM-00",
      "EM-17",
      "em-01",
      "__proto__",
      "constructor",
      "toString",
      "hasOwnProperty",
      "",
      5,
      null,
    ]) {
      expect(go({ template, params: {} }), String(template)).toStrictEqual(INVALID);
    }
    for (const request of [
      null,
      undefined,
      "EM-10",
      5,
      [],
      [valid()],
      new Map(),
      Object.create({ template: "EM-10", params: {} }),
    ]) {
      expect(go(request)).toStrictEqual(INVALID);
    }
  });

  it("rejects wrong-kind, raw, forged and malformed parameter values", () => {
    const email = mailValue("email", "you@example.com");
    const bad: unknown[] = [
      email,
      "123456",
      123456,
      null,
      undefined,
      [],
      { kind: "code", value: "123456", extra: true },
      { kind: "code" },
      { value: "123456" },
      { kind: "email", value: "123456" },
      { kind: "code", value: "12345a" },
      { kind: "code", value: "123456\r\n" },
      { kind: "code", value: 123456 },
      Object.create({ kind: "code", value: "123456" }),
    ];
    for (const value of bad) {
      expect(go(build("EM-10", { code: value })), JSON.stringify(value)).toStrictEqual(INVALID);
    }
    expect(go(build("EM-10", { validForMinutes: { kind: "count", value: "10" } }))).toStrictEqual(
      INVALID,
    );
    expect(go(build("EM-10", { validForMinutes: { kind: "count", value: 0 } }))).toStrictEqual(
      INVALID,
    );
    expect(
      go(build("EM-06", { signInDateTime: { kind: "date", value: "yesterday" } })),
    ).toStrictEqual(INVALID);
    expect(
      go(build("EM-06", { deviceTypeWord: { kind: "device", value: "<b>x</b>" } })),
    ).toStrictEqual(INVALID);
    expect(
      go(build("EM-12", { actionLabel: { kind: "action", value: "wipe the vault" } })),
    ).toStrictEqual(INVALID);
    expect(
      go(build("EM-10", { accountEmail: { kind: "email", value: "a@b.co\r\nBcc: x@y.co" } })),
    ).toStrictEqual(INVALID);
  });

  it("rejects a host, server name or url that does not belong to the configured domain", () => {
    expect(
      go(build("EM-10", { serverHost: mailValue("host", "other.example.com") })),
    ).toStrictEqual(INVALID);
    expect(
      go(build("EM-16", { serverName: mailValue("displayName", "Another Name") })),
    ).toStrictEqual(INVALID);
    const foreign = [
      mailLink("https://evil.example.com", ["verify", "x"]),
      { kind: "url", value: "http://vault.example.com/verify/x" },
      { kind: "url", value: "javascript:alert(1)" },
      { kind: "url", value: "https://vault.example.com.evil.test/verify/x" },
      { kind: "url", value: "https://vault.example.com@evil.test/verify/x" },
      { kind: "url", value: "https://vault.example.com/verify/x\r\nBcc: a@b.co" },
      { kind: "url", value: "not a url" },
      { kind: "url", value: "" },
    ];
    for (const verifyUrl of foreign) {
      expect(go(build("EM-02", { verifyUrl })), JSON.stringify(verifyUrl)).toStrictEqual(INVALID);
    }
  });

  it("enforces the configured base path for links", () => {
    const based = createMailer({
      domain: `${DOMAIN}/base`,
      serverName: mailValue("displayName", NAME),
    });
    const inside = mailLink(`${DOMAIN}/base`, ["verify", "tok"]);
    const outside = mailLink(DOMAIN, ["verify", "tok"]);
    expect(go(build("EM-02", { verifyUrl: inside }), based).ok).toBe(true);
    expect(go(build("EM-02", { verifyUrl: outside }), based)).toStrictEqual(INVALID);
  });

  it("catches hostile getters, proxies and errors without leaking a cause", () => {
    const hostileValue = {};
    Object.defineProperty(hostileValue, "kind", {
      enumerable: true,
      get: () => {
        throw new Error("GETTER-SECRET");
      },
    });
    Object.defineProperty(hostileValue, "value", {
      enumerable: true,
      get: () => {
        throw new Error("GETTER-SECRET");
      },
    });
    const hostileParams = build("EM-10").params;
    Object.defineProperty(hostileParams, "code", {
      enumerable: true,
      get: () => {
        throw new Error("GETTER-SECRET");
      },
    });
    const hostileTemplate = { params: build("EM-10").params };
    Object.defineProperty(hostileTemplate, "template", {
      enumerable: true,
      get: () => {
        throw new Error("GETTER-SECRET");
      },
    });
    const trap = (name: string) => ({
      [name]: () => {
        throw new Error("GETTER-SECRET");
      },
    });
    const proxies = [
      new Proxy({}, trap("ownKeys")),
      new Proxy({}, trap("getPrototypeOf")),
      new Proxy({}, trap("getOwnPropertyDescriptor")),
      new Proxy({ template: "EM-10", params: {} }, trap("get")),
      { template: "EM-10", params: new Proxy({}, trap("ownKeys")) },
    ];
    const requests: unknown[] = [
      build("EM-10", { code: hostileValue }),
      { template: "EM-10", params: hostileParams },
      hostileTemplate,
      ...proxies,
    ];
    for (const request of requests) {
      let result: RenderResult | undefined;
      expect(() => {
        result = go(request);
      }).not.toThrow();
      expect(result).toStrictEqual(INVALID);
      expect(JSON.stringify(result)).not.toContain("GETTER-SECRET");
      expect(Object.keys(result as object).sort()).toEqual(["code", "ok"]);
    }
  });

  it("rejects never-list canaries without a render or diagnostic payload", () => {
    const spies = spyConsole();
    const forbidden = {
      masterPassword: "NEVER-PASSWORD-CANARY",
      passwordHash: "NEVER-HASH-CANARY",
      key: "NEVER-KEY-CANARY",
      encString: "NEVER-ENCSTRING-CANARY",
      itemName: "NEVER-ITEM-CANARY",
      recoveryCode: "NEVER-RECOVERY-CANARY",
      totpSecret: "NEVER-TOTP-CANARY",
    };
    for (const id of IDS) {
      for (const [name, value] of Object.entries(forbidden)) {
        const result = go(build(id, { [name]: value }));
        expect(result).toStrictEqual(INVALID);
        expect(JSON.stringify(result)).not.toContain(value);
      }
    }
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it("returns errors that contain none of the rendered content or recipients", () => {
    const canary = "CANARY-PASSWORD-hunter2";
    const result = go(
      build("EM-10", {
        accountEmail: { kind: "email", value: `${canary}@` },
        code: mailValue("code", "918273"),
      }),
    );
    expect(result).toStrictEqual(INVALID);
    expect(JSON.stringify(result)).not.toContain(canary);
    expect(JSON.stringify(result)).not.toContain("918273");
  });
});

describe("createMailer: context validation", () => {
  const good = { domain: DOMAIN };
  const BAD_CONTEXTS: unknown[] = [
    null,
    undefined,
    "https://vault.example.com",
    [],
    {},
    { domain: "http://vault.example.com" },
    { domain: "https://user:pw@vault.example.com" },
    { domain: "https://vault.example.com?x=1" },
    { domain: "https://vault.example.com#f" },
    { domain: "not a url" },
    { domain: "https://vault.example.com\r\n" },
    { ...good, serverName: "Raw Name" },
    { ...good, serverName: mailValue("email", "you@example.com") },
    { ...good, serverName: { kind: "displayName", value: "x", extra: 1 } },
    { ...good, replyMonitored: "yes" },
    { ...good, extra: true },
    Object.create({ domain: DOMAIN }),
    Object.defineProperty({}, "domain", {
      enumerable: true,
      get: () => {
        throw new Error("GETTER-SECRET");
      },
    }),
  ];

  it("throws a static error without cause for each bad context", () => {
    for (const context of BAD_CONTEXTS) {
      const error = thrown(() => createMailer(context as never));
      expect(error.message).toBe("invalid-mail-input");
      expect(error.cause).toBeUndefined();
      expect(String(error)).not.toContain("GETTER-SECRET");
    }
  });
});

// ---------------------------------------------------------------- transports

const CANARY = {
  email: "canary-recipient@example.com",
  code: "918273",
  token: "CANARY-TOKEN-ZZ",
  hint: "CANARY-HINT-hunter2",
  key: "CANARY-KEY-abc",
  password: "CANARY-PASSWORD-never-render",
  idempotency: "CANARY-IDEMPOTENCY-7f3a",
};

function canaryMessages(): MailMessage[] {
  const requests = [
    build("EM-10", { code: mailValue("code", CANARY.code) }),
    build("EM-02", { verifyUrl: mailLink(DOMAIN, ["verify", CANARY.token]) }),
    build("EM-07", { hintText: mailValue("hint", CANARY.hint) }),
  ];
  return requests.map((request) => ({
    ...message(go(request)),
    to: [mailValue("email", CANARY.email)] as const,
    from: mailValue("email", "sender@example.com"),
    headers: { "X-Canary-Key": CANARY.key, "X-Canary-Password": CANARY.password },
    idempotencyKey: CANARY.idempotency,
  }));
}

function expectNoCanaries(serialized: string): void {
  for (const secret of Object.values(CANARY)) expect(serialized).not.toContain(secret);
  expect(serialized).not.toContain("Remember the lake");
  expect(serialized).not.toContain("you@example.com");
  expect(serialized).not.toContain("<html");
}

function spyConsole() {
  return (["log", "info", "warn", "error", "debug"] as const).map((name) =>
    vi.spyOn(console, name).mockImplementation(() => {}),
  );
}

describe("none transport", () => {
  it("returns a deterministic not-sent result and exposes nothing", async () => {
    const spies = spyConsole();
    const none = createNoneTransport();
    const results: unknown[] = [];
    for (const mail of canaryMessages()) {
      results.push(await none.send(mail), await none.send(mail));
    }
    for (const result of results)
      expect(result).toStrictEqual({ status: "not-sent", code: "mail-disabled" });
    expect(none.capabilities()).toStrictEqual({
      maxRecipients: 1,
      maxBytes: 0,
      supportsIdempotency: false,
    });
    expect(await none.healthCheck()).toStrictEqual({ status: "disabled" });
    expectNoCanaries(JSON.stringify([results, none.capabilities(), await none.healthCheck()]));
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it("never reads the message, even throwing getters", async () => {
    const accessed: string[] = [];
    const hostile = {};
    for (const key of [
      "category",
      "copyStatus",
      "fromName",
      "subject",
      "text",
      "html",
      "to",
      "from",
      "replyTo",
      "headers",
      "idempotencyKey",
    ]) {
      Object.defineProperty(hostile, key, {
        enumerable: true,
        get: () => {
          accessed.push(key);
          throw new Error("GETTER-SECRET");
        },
      });
    }
    const none = createNoneTransport();
    await expect(none.send(hostile as MailMessage)).resolves.toStrictEqual({
      status: "not-sent",
      code: "mail-disabled",
    });
    await expect(none.send(undefined as never)).resolves.toStrictEqual({
      status: "not-sent",
      code: "mail-disabled",
    });
    expect(accessed).toEqual([]);
  });
});

describe("log transport", () => {
  it("is guarded to the dev environment with a static error", () => {
    const sink = vi.fn();
    expect(() => createLogTransport("dev", sink)).not.toThrow();
    for (const environment of ["production", "prod", "staging", "DEV", "", undefined, null, 1]) {
      const error = thrown(() => createLogTransport(environment as never, sink));
      expect(error.message).toBe("invalid-mail-transport");
      expect(error.cause).toBeUndefined();
    }
    for (const log of [undefined, null, "log", {}]) {
      expect(thrown(() => createLogTransport("dev", log as never)).message).toBe(
        "invalid-mail-transport",
      );
    }
    expect(sink).not.toHaveBeenCalled();
  });

  it("logs only {transport, category, status} and returns a metadata-only result", async () => {
    const spies = spyConsole();
    const calls: unknown[] = [];
    const log = createLogTransport("dev", (metadata) => {
      calls.push(metadata);
    });
    const messages = canaryMessages();
    const results: unknown[] = [];
    for (const mail of messages) results.push(await log.send(mail));
    expect(calls).toStrictEqual([
      { transport: "log", category: "EM-10", status: "not-sent" },
      { transport: "log", category: "EM-02", status: "not-sent" },
      { transport: "log", category: "EM-07", status: "not-sent" },
    ]);
    for (const call of calls) {
      expect(Object.keys(call as object).sort()).toEqual(["category", "status", "transport"]);
      expect(Object.isFrozen(call)).toBe(true);
    }
    for (const result of results)
      expect(result).toStrictEqual({ status: "not-sent", code: "metadata-only" });
    expect(log.capabilities()).toStrictEqual({
      maxRecipients: 1,
      maxBytes: 0,
      supportsIdempotency: false,
    });
    expect(await log.healthCheck()).toStrictEqual({ status: "inert" });
    expectNoCanaries(JSON.stringify([calls, results, log.capabilities(), await log.healthCheck()]));
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it("reads only the category from the message", async () => {
    const accessed: string[] = [];
    const hostile: Record<string, unknown> = { category: "EM-10" };
    for (const key of [
      "fromName",
      "subject",
      "text",
      "html",
      "to",
      "from",
      "headers",
      "idempotencyKey",
    ]) {
      Object.defineProperty(hostile, key, {
        enumerable: true,
        get: () => {
          accessed.push(key);
          throw new Error("GETTER-SECRET");
        },
      });
    }
    const calls: unknown[] = [];
    const log = createLogTransport("dev", (metadata) => {
      calls.push(metadata);
    });
    await expect(log.send(hostile as unknown as MailMessage)).resolves.toStrictEqual({
      status: "not-sent",
      code: "metadata-only",
    });
    expect(accessed).toEqual([]);
    expect(calls).toStrictEqual([{ transport: "log", category: "EM-10", status: "not-sent" }]);
  });

  it("rejects unknown categories without logging", async () => {
    const sink = vi.fn();
    const log = createLogTransport("dev", sink);
    for (const category of ["EM-00", "EM-17", "toString", "__proto__", "", 5, null, undefined]) {
      const result = await log.send({ category } as unknown as MailMessage);
      expect(result).toStrictEqual({ status: "permanent", code: "invalid-mail-category" });
    }
    expect(sink).not.toHaveBeenCalled();
  });

  it("sanitizes an async-rejecting metadata sink before send resolves", async () => {
    const spies = spyConsole();
    const failing = createLogTransport("dev", async () => {
      throw new Error("ASYNC-SINK-SECRET canary-recipient@example.com");
    });
    const result = await failing.send(canaryMessages()[0] as MailMessage);
    expect(result).toStrictEqual({ status: "permanent", code: "mail-diagnostics-unavailable" });
    expect(JSON.stringify(result)).not.toContain("ASYNC-SINK-SECRET");
    expectNoCanaries(JSON.stringify(result));
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    // The Workers test harness also fails on any unhandled rejected promise.
  });

  it("returns a static diagnostics code when the message or the sink throws", async () => {
    const throwingCategory = {};
    Object.defineProperty(throwingCategory, "category", {
      enumerable: true,
      get: () => {
        throw new Error("GETTER-SECRET");
      },
    });
    const sink = vi.fn();
    const log = createLogTransport("dev", sink);
    for (const hostile of [throwingCategory, null, undefined]) {
      const result = await log.send(hostile as unknown as MailMessage);
      expect(result).toStrictEqual({ status: "permanent", code: "mail-diagnostics-unavailable" });
      expect(JSON.stringify(result)).not.toContain("GETTER-SECRET");
    }
    expect(sink).not.toHaveBeenCalled();

    const failing = createLogTransport("dev", () => {
      throw new Error("SINK-SECRET canary-recipient@example.com");
    });
    const [first] = canaryMessages();
    const result = await failing.send(first as MailMessage);
    expect(result).toStrictEqual({ status: "permanent", code: "mail-diagnostics-unavailable" });
    expect(JSON.stringify(result)).not.toContain("SINK-SECRET");
    expectNoCanaries(JSON.stringify(result));
  });
});
