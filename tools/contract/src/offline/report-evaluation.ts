// SPDX-License-Identifier: AGPL-3.0-or-later
export type FixtureItem = {
  id: string;
  name: string;
  ownerSubjectId: string;
  organizationId: string | null;
  shared: boolean;
  trash: boolean;
  archived: boolean;
  data:
    | { state: "unavailable" }
    | {
        state: "decrypted";
        type: "login" | "other";
        password: string | null;
        uris: string[];
        authenticator: "stored" | "not-stored" | "unavailable";
      };
};
export type Fixture = {
  kind: "oc5-synthetic-v1";
  subjectId: string;
  items: FixtureItem[];
  directory: null | { domains: string[] };
};
export type ReportServices = {
  estimatorId: "zxcvbn-4.4.2-empty-context-v1";
  estimateScore: (password: string) => unknown;
  domainResolverId: "injected-registrable-domain-v1";
  registrableDomain: (canonicalHostname: string) => unknown;
};
export type ItemReason =
  | "not-login"
  | "no-password"
  | "empty-password"
  | "no-website"
  | "data-unavailable"
  | "password-too-long"
  | "estimator-unavailable"
  | "invalid-uri"
  | "domain-unresolved"
  | "authenticator-unavailable";
export type ItemResult =
  | { id: string; state: "checked"; reason: null }
  | { id: string; state: "not-applicable" | "could-not-check"; reason: ItemReason };
export type Report<F> = { status: "evaluated"; items: ItemResult[]; findings: F[] };
export type WeakCategory =
  | "empty_password"
  | "s0_too_guessable"
  | "s1_very_guessable"
  | "s2_somewhat_guessable"
  | "s3_safely_unguessable"
  | "s4_very_unguessable";
export type ReuseFinding = { itemIds: string[] };
export type WeakFinding = { id: string; category: WeakCategory };
export type UnsecuredFinding = { id: string; uriIndices: number[] };
export type InactiveFinding = { id: string; domains: string[] };
export type InactiveReport =
  | Report<InactiveFinding>
  | { status: "unavailable"; reason: "directory-not-supplied" | "directory-invalid" };
export type Exclusion = { id: string; reason: "other-owner" | "organization" | "shared" | "trash" };
export type Evaluation =
  | { ok: false; reason: "invalid-input" }
  | {
      ok: true;
      contract: "oc5-synthetic-v1";
      excluded: Exclusion[];
      reused: Report<ReuseFinding>;
      weak: Report<WeakFinding>;
      unsecured: Report<UnsecuredFinding>;
      inactive2FA: InactiveReport;
    };

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function keys(value: Record<string, unknown>, expected: string[]): boolean {
  const actual = Reflect.ownKeys(value);
  return actual.length === expected.length && expected.every((key) => Object.hasOwn(value, key));
}
function scalar(value: unknown): value is string {
  return (
    typeof value === "string" &&
    !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value)
  );
}
function scalarArray(value: unknown, limit: number, maxLength = Infinity): value is string[] {
  if (!Array.isArray(value) || value.length > limit) return false;
  for (let index = 0; index < value.length; index++) {
    const entry: unknown = value[index];
    if (!scalar(entry) || entry.length > maxLength) return false;
  }
  return true;
}
function token(value: unknown): value is string {
  return typeof value === "string" && /^[a-z][a-z0-9-]{0,63}$/.test(value);
}
function validData(value: unknown): boolean {
  if (!object(value)) return false;
  if (value.state === "unavailable") return keys(value, ["state"]);
  return (
    keys(value, ["state", "type", "password", "uris", "authenticator"]) &&
    value.state === "decrypted" &&
    (value.type === "login" || value.type === "other") &&
    (value.password === null || scalar(value.password)) &&
    scalarArray(value.uris, 16, 2048) &&
    ["stored", "not-stored", "unavailable"].includes(value.authenticator as string)
  );
}
function excludedReason(item: FixtureItem, subjectId: string): Exclusion["reason"] | null {
  if (item.ownerSubjectId !== subjectId) return "other-owner";
  if (item.organizationId !== null) return "organization";
  if (item.shared) return "shared";
  if (item.trash) return "trash";
  return null;
}
function checked(id: string): ItemResult {
  return { id, state: "checked", reason: null };
}
function skipped(
  id: string,
  state: "not-applicable" | "could-not-check",
  reason: ItemReason,
): ItemResult {
  return { id, state, reason };
}
function loginState(item: FixtureItem): ItemResult | null {
  if (item.data.state === "unavailable")
    return skipped(item.id, "could-not-check", "data-unavailable");
  if (item.data.type !== "login") return skipped(item.id, "not-applicable", "not-login");
  return null;
}
function passwordState(item: FixtureItem): ItemResult | null {
  const state = loginState(item);
  if (state) return state;
  if (item.data.state === "decrypted" && item.data.password === null)
    return skipped(item.id, "not-applicable", "no-password");
  return null;
}
function compare(a: FixtureItem, b: FixtureItem): number {
  return a.name < b.name ? -1 : a.name > b.name ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/** Report functions accept already validated, personal-only items from evaluateReports. */
export function evaluateReuse(items: readonly FixtureItem[]): Report<ReuseFinding> {
  const result: Report<ReuseFinding> = { status: "evaluated", items: [], findings: [] };
  const groups = new Map<string, FixtureItem[]>();
  for (const item of items) {
    const state = passwordState(item);
    if (state) {
      result.items.push(state);
      continue;
    }
    if (item.data.state !== "decrypted" || item.data.password === null) continue;
    const password = item.data.password;
    if (password === "") {
      result.items.push(skipped(item.id, "not-applicable", "empty-password"));
      continue;
    }
    result.items.push(checked(item.id));
    const group = groups.get(password) ?? [];
    group.push(item);
    groups.set(password, group);
  }
  const repeated = [...groups.values()].filter(
    (group): group is [FixtureItem, FixtureItem, ...FixtureItem[]] => group.length > 1,
  );
  for (const group of repeated) group.sort(compare);
  repeated.sort((a, b) => compare(a[0], b[0]));
  result.findings = repeated.map((group) => ({ itemIds: group.map((item) => item.id) }));
  return result;
}

export function evaluateWeak(
  items: readonly FixtureItem[],
  services: ReportServices,
): Report<WeakFinding> {
  const result: Report<WeakFinding> = { status: "evaluated", items: [], findings: [] };
  const categories = [
    "s0_too_guessable",
    "s1_very_guessable",
    "s2_somewhat_guessable",
    "s3_safely_unguessable",
    "s4_very_unguessable",
  ] as const;
  for (const item of items) {
    const state = passwordState(item);
    if (state) {
      result.items.push(state);
      continue;
    }
    if (item.data.state !== "decrypted" || item.data.password === null) continue;
    const password = item.data.password;
    if (password.length > 100) {
      result.items.push(skipped(item.id, "could-not-check", "password-too-long"));
      continue;
    }
    if (password === "") {
      result.items.push(checked(item.id));
      result.findings.push({ id: item.id, category: "empty_password" });
      continue;
    }
    let score: unknown;
    try {
      score = services.estimateScore(password);
    } catch {
      score = undefined;
    }
    if (typeof score !== "number" || !Number.isInteger(score) || score < 0 || score > 4) {
      result.items.push(skipped(item.id, "could-not-check", "estimator-unavailable"));
      continue;
    }
    result.items.push(checked(item.id));
    if (score < 3) result.findings.push({ id: item.id, category: categories[score as 0 | 1 | 2] });
  }
  return result;
}

type Website =
  | { kind: "invalid" }
  | { kind: "non-web" }
  | { kind: "web"; http: boolean; host: string };
function ip(host: string): boolean {
  return host.startsWith("[") || /^(?:[0-9]+\.){3}[0-9]+$/.test(host);
}
function dnsName(host: string): boolean {
  return (
    host.length <= 253 &&
    host.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  );
}
function domain(value: unknown): value is string {
  return typeof value === "string" && dnsName(value) && value.includes(".") && !ip(value);
}
function website(uri: string): Website {
  if (
    !uri ||
    [...uri].some(
      (char) => char.charCodeAt(0) <= 32 || char.charCodeAt(0) === 127 || char === "\\",
    ) ||
    !/^[a-z][a-z0-9+.-]*:/i.test(uri)
  )
    return { kind: "invalid" };
  const web = /^https?:/i.test(uri);
  if (web && !/^https?:\/\/[^/?#]+/i.test(uri)) return { kind: "invalid" };
  try {
    const url = new URL(uri);
    if (url.username || url.password) return { kind: "invalid" };
    if (!web) return { kind: "non-web" };
    const host = url.hostname.replace(/\.$/, "");
    if (!host || (!ip(host) && !dnsName(host))) return { kind: "invalid" };
    return { kind: "web", http: url.protocol === "http:", host };
  } catch {
    return { kind: "invalid" };
  }
}

export function evaluateUnsecured(items: readonly FixtureItem[]): Report<UnsecuredFinding> {
  const result: Report<UnsecuredFinding> = { status: "evaluated", items: [], findings: [] };
  for (const item of items) {
    if (item.data.state === "unavailable") {
      result.items.push(skipped(item.id, "could-not-check", "data-unavailable"));
      continue;
    }
    const sites = item.data.uris.map(website);
    const indices = sites.flatMap((site, index) =>
      site.kind === "web" && site.http ? [index] : [],
    );
    if (indices.length) {
      result.items.push(checked(item.id));
      result.findings.push({ id: item.id, uriIndices: indices });
    } else if (sites.some((site) => site.kind === "invalid")) {
      result.items.push(skipped(item.id, "could-not-check", "invalid-uri"));
    } else if (sites.some((site) => site.kind === "web")) {
      result.items.push(checked(item.id));
    } else result.items.push(skipped(item.id, "not-applicable", "no-website"));
  }
  return result;
}
function resolve(host: string, services: ReportServices): string | null | undefined {
  if (ip(host) || !host.includes(".")) return null;
  try {
    const resolved = services.registrableDomain(host);
    if (resolved === null) return null;
    if (domain(resolved) && (host === resolved || host.endsWith(`.${resolved}`))) return resolved;
  } catch {
    /* Unknown remains unknown; never retain provider exceptions. */
  }
  return undefined;
}
export function evaluateInactive2FA(
  items: readonly FixtureItem[],
  directory: Fixture["directory"],
  services: ReportServices,
): InactiveReport {
  if (directory === null) return { status: "unavailable", reason: "directory-not-supplied" };
  const domains = new Set<string>();
  for (let index = 0; index < directory.domains.length; index++) {
    const entry = directory.domains[index];
    if (!domain(entry) || domains.has(entry) || resolve(entry, services) !== entry)
      return { status: "unavailable", reason: "directory-invalid" };
    domains.add(entry);
  }
  const result: Report<InactiveFinding> = { status: "evaluated", items: [], findings: [] };
  for (const item of items) {
    const state = loginState(item);
    if (state) {
      result.items.push(state);
      continue;
    }
    if (item.data.state !== "decrypted") continue;
    const sites = item.data.uris.map(website);
    const hosts = sites.flatMap((site) => (site.kind === "web" ? [site.host] : []));
    const invalid = sites.some((site) => site.kind === "invalid");
    if (!hosts.length) {
      result.items.push(
        skipped(
          item.id,
          invalid ? "could-not-check" : "not-applicable",
          invalid ? "invalid-uri" : "no-website",
        ),
      );
      continue;
    }
    if (item.data.authenticator === "stored") {
      result.items.push(checked(item.id));
      continue;
    }
    const resolved = hosts.map((host) => resolve(host, services));
    const matches = [
      ...new Set(
        resolved.filter(
          (value): value is string => typeof value === "string" && domains.has(value),
        ),
      ),
    ].sort();
    if (matches.length) {
      if (item.data.authenticator === "unavailable")
        result.items.push(skipped(item.id, "could-not-check", "authenticator-unavailable"));
      else {
        result.items.push(checked(item.id));
        result.findings.push({ id: item.id, domains: matches });
      }
    } else if (invalid) result.items.push(skipped(item.id, "could-not-check", "invalid-uri"));
    else if (resolved.includes(undefined))
      result.items.push(skipped(item.id, "could-not-check", "domain-unresolved"));
    else result.items.push(checked(item.id));
  }
  return result;
}

export function evaluateReports(input: unknown, services: ReportServices): Evaluation {
  try {
    if (
      !object(input) ||
      !keys(input, ["kind", "subjectId", "items", "directory"]) ||
      input.kind !== "oc5-synthetic-v1" ||
      !token(input.subjectId) ||
      !Array.isArray(input.items) ||
      input.items.length > 256
    )
      return { ok: false, reason: "invalid-input" };
    if (
      !object(services) ||
      !keys(services, ["estimatorId", "estimateScore", "domainResolverId", "registrableDomain"]) ||
      services.estimatorId !== "zxcvbn-4.4.2-empty-context-v1" ||
      services.domainResolverId !== "injected-registrable-domain-v1" ||
      typeof services.estimateScore !== "function" ||
      typeof services.registrableDomain !== "function"
    )
      return { ok: false, reason: "invalid-input" };
    if (
      input.directory !== null &&
      (!object(input.directory) ||
        !keys(input.directory, ["domains"]) ||
        !scalarArray(input.directory.domains, 4096))
    )
      return { ok: false, reason: "invalid-input" };
    const seen = new Set<string>();
    const included: FixtureItem[] = [];
    const excluded: Exclusion[] = [];
    // Complete structural validation before invoking any injected service.
    for (const value of input.items) {
      if (
        !object(value) ||
        !keys(value, [
          "id",
          "name",
          "ownerSubjectId",
          "organizationId",
          "shared",
          "trash",
          "archived",
          "data",
        ]) ||
        !token(value.id) ||
        seen.has(value.id) ||
        !scalar(value.name) ||
        value.name.length > 256 ||
        !token(value.ownerSubjectId) ||
        (value.organizationId !== null && !token(value.organizationId)) ||
        typeof value.shared !== "boolean" ||
        typeof value.trash !== "boolean" ||
        typeof value.archived !== "boolean"
      )
        return { ok: false, reason: "invalid-input" };
      seen.add(value.id);
      const item = value as FixtureItem;
      const reason = excludedReason(item, input.subjectId);
      if (reason) excluded.push({ id: item.id, reason });
      else included.push(item);
    }
    if (!included.every((item) => validData(item.data)))
      return { ok: false, reason: "invalid-input" };
    return {
      ok: true,
      contract: "oc5-synthetic-v1",
      excluded,
      reused: evaluateReuse(included),
      weak: evaluateWeak(included, services),
      unsecured: evaluateUnsecured(included),
      inactive2FA: evaluateInactive2FA(included, input.directory as Fixture["directory"], services),
    };
  } catch {
    return { ok: false, reason: "invalid-input" };
  }
}
