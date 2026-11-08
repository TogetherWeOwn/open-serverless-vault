// SPDX-License-Identifier: AGPL-3.0-or-later
import { CATALOGUE } from "./catalogue";
import { domainUrl, type MailValue, type ValueKind, validValue } from "./values";

export type TemplateId = keyof typeof CATALOGUE;
export type TemplateParameters<T extends TemplateId> = {
  [P in keyof (typeof CATALOGUE)[T]["params"]]: MailValue<
    (typeof CATALOGUE)[T]["params"][P] & ValueKind
  >;
};
export type MailRequest = {
  [T in TemplateId]: { template: T; params: TemplateParameters<T> };
}[TemplateId];

/** Bodies and recipients are sensitive even in this offline, synthetic-only slice. */
export interface RenderedMail {
  category: TemplateId;
  copyStatus: "S4-pending";
  fromName: string;
  subject: string;
  text: string;
  html: string;
}
export type RenderResult =
  | { ok: true; message: RenderedMail }
  | { ok: false; code: "invalid-mail-input" };
export interface Mailer {
  render(request: MailRequest): RenderResult;
}
export interface MailerContext {
  domain: string;
  serverName?: MailValue<"displayName">;
  replyMonitored?: boolean;
}

function record(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  return Reflect.ownKeys(value).every((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return (
      typeof key === "string" &&
      descriptor !== undefined &&
      descriptor.enumerable &&
      "value" in descriptor
    );
  });
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && own.every((key) => keys.includes(key));
}

function typedValue(value: unknown, kind: ValueKind): value is MailValue<ValueKind> {
  return (
    record(value) &&
    exactKeys(value, ["kind", "value"]) &&
    value.kind === kind &&
    validValue(kind, value.value)
  );
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[
      character
    ] as string;
  });
}

function header(value: string): string {
  return [...value]
    .filter((character) => ![10, 13, 8232, 8233].includes(character.charCodeAt(0)))
    .join("");
}

function dateText(value: string): string {
  const date = new Date(value);
  const month = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ][date.getUTCMonth()];
  return `${value.slice(11, 16)} on ${date.getUTCDate()} ${month} ${date.getUTCFullYear()} (UTC)`;
}

function wrap(value: string): string {
  return value
    .split("\n")
    .map((line) => {
      if (line.startsWith("https://")) return line;
      return line.replace(/(.{1,78})(?: +|$)/g, "$1\n").trimEnd();
    })
    .join("\n");
}

/** Explicit offline construction only. No transport selection or runtime registration. */
export function createMailer(context: MailerContext): Mailer {
  let domain: URL;
  let serverName: string;
  let monitored: boolean;
  try {
    if (
      !record(context) ||
      !Object.keys(context).every((key) => ["domain", "serverName", "replyMonitored"].includes(key))
    ) {
      throw new Error();
    }
    domain = domainUrl(context.domain);
    if (context.serverName !== undefined && !typedValue(context.serverName, "displayName")) {
      throw new Error();
    }
    if (context.replyMonitored !== undefined && typeof context.replyMonitored !== "boolean") {
      throw new Error();
    }
    serverName = header(context.serverName?.value ?? "") || domain.host;
    monitored = context.replyMonitored ?? false;
  } catch {
    throw new Error("invalid-mail-input");
  }

  return {
    render(request): RenderResult {
      try {
        if (
          !record(request) ||
          !exactKeys(request, ["template", "params"]) ||
          typeof request.template !== "string" ||
          !Object.hasOwn(CATALOGUE, request.template) ||
          !record(request.params)
        ) {
          return { ok: false, code: "invalid-mail-input" };
        }
        const template = CATALOGUE[request.template as TemplateId];
        if (!exactKeys(request.params, Object.keys(template.params))) {
          return { ok: false, code: "invalid-mail-input" };
        }
        const values: Record<string, string> = { serverName, serverHost: domain.host };
        for (const [name, kind] of Object.entries(template.params)) {
          const value: unknown = (request.params as Record<string, unknown>)[name];
          if (!typedValue(value, kind)) return { ok: false, code: "invalid-mail-input" };
          if (kind === "host" && value.value !== domain.host)
            return { ok: false, code: "invalid-mail-input" };
          if (name === "serverName") {
            if ((header(String(value.value)) || domain.host) !== serverName)
              return { ok: false, code: "invalid-mail-input" };
            values[name] = serverName;
          } else if (kind === "url") {
            const url = new URL(String(value.value));
            const prefix = `${domain.pathname.replace(/\/$/, "")}/`;
            if (url.origin !== domain.origin || !url.pathname.startsWith(prefix)) {
              return { ok: false, code: "invalid-mail-input" };
            }
            values[name] = url.href;
          } else {
            values[name] = kind === "date" ? dateText(String(value.value)) : String(value.value);
            if (kind !== "hint") values[name] = header(values[name] as string);
          }
        }
        const interpolate = (source: string): string =>
          source.replace(/〈(\w+)〉/g, (_, key: string) => {
            if (!Object.hasOwn(values, key)) throw new Error();
            return values[key] as string;
          });
        let subject = interpolate(template.subject);
        if (request.template === "EM-05" && !values.inviterDisplayName) {
          subject = `You've been invited to ${values.serverName}`;
        }
        const sourceParagraphs = template.body.split("\n\n");
        const paragraphs = sourceParagraphs.map((part) =>
          interpolate(part.replace(/\n(?!- )/g, " ")),
        );
        const heading = paragraphs.shift() as string;
        const firstParagraph = (sourceParagraphs[1] ?? "").replace(/\n/g, " ");
        const firstSentence =
          firstParagraph.match(/^.*?[.!?](?:\s|$)/)?.[0].trim() ?? firstParagraph;
        const preheader = escapeHtml(interpolate(firstSentence));
        const footer = [
          `Sent by ${serverName} (${domain.host}) because ${template.reason}.`,
          `This is an automated message. ${monitored ? "If you need help, contact whoever runs this server." : "Replies to this address aren't read."}`,
          "Your vault stays encrypted on this server — this email never contains your master password or anything in your vault.",
        ];
        const htmlParagraphs = paragraphs.map((part) => {
          if ("link" in template && part === values[template.link.param]) {
            const url = escapeHtml(part);
            return `<p><a href="${url}">${escapeHtml(template.link.label)}</a></p><p>Or copy this address into your browser:</p><p>${url}</p>`;
          }
          return `<p>${escapeHtml(part).replace(/\r\n|\r|\n/g, "<br>")}</p>`;
        });
        return {
          ok: true,
          message: {
            category: request.template as TemplateId,
            copyStatus: "S4-pending",
            fromName: serverName,
            subject: header(subject),
            text: [heading, ...paragraphs, "--", ...footer]
              .map((part) => (part === values.hintText ? part : wrap(part)))
              .join("\n\n"),
            html: `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(header(subject))}</title></head><body><div hidden aria-hidden="true">${preheader}</div><h1>${escapeHtml(heading)}</h1>${htmlParagraphs.join("")}<footer>${footer.map((part) => `<p>${escapeHtml(part)}</p>`).join("")}</footer></body></html>`,
          },
        };
      } catch {
        return { ok: false, code: "invalid-mail-input" };
      }
    },
  };
}
