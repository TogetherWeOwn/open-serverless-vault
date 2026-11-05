// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin route integration (m1-spec §3.2, ADR-008 §8.6–§8.7, UX §5–§6).
 *
 * Runs the real Hono app against the Miniflare D1 binding with per-test
 * secrets: the setup token, AUTH_KEK root and DOMAIN are generated here, so
 * no committed file ever holds one. PBKDF2 runs are real (600k) but rare —
 * tests that never verify seed a dummy verifier row by SQL instead.
 */
import { createExecutionContext, env } from "cloudflare:test";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import migration0001 from "../../migrations/0001_initial.sql?raw";
import migration0002 from "../../migrations/0002_admin_audit.sql?raw";
import { createApp } from "../../src/app";
import { resetFallbackForTests } from "../../src/auth/admin-rate-limit";
import { deriveSubKey, parseRoot, throttleRowKey } from "../../src/auth/admin-throttle";
import { generateToken, generationHash } from "../../src/auth/admin-token";
import { readCounter, recordLoginAttempt, recordSetupFailure } from "../../src/db/admin";
import type { Env } from "../../src/env";
import { clearFallbackLimits } from "../../src/http/admission";
import worker from "../../src/index";
import { applySqlScript } from "../migrations/harness";

const HOST = "vault.example";
const ORIGIN = `https://${HOST}`;
/** `DOMAIN` is always an origin URL (`parseDomainVar`, deploy check OSV-D106). */
const DOMAIN = ORIGIN;
const PASS = "correct horse battery staple extra words here";

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const TOKEN = generateToken(crypto.getRandomValues(new Uint8Array(13)));
const WRONG = ["BBBBBBBBBBBBBBBBBBBB", "CCCCCCCCCCCCCCCCCCCC", "DDDDDDDDDDDDDDDDDDDD"];
const KEK = `testkek1.${b64url(crypto.getRandomValues(new Uint8Array(32)))}`;

function testEnv(overrides: Record<string, unknown> = {}): Env {
  return {
    DB: (env as Env).DB,
    DOMAIN,
    ADMIN_SETUP_TOKEN: TOKEN,
    AUTH_KEK: KEK,
    APP_VERSION: "9.9.9-test",
    DEPLOY_GIT_HASH: "abc1234",
    DEPLOY_DATE_UTC: "2026-11-01",
    ...overrides,
  } as unknown as Env;
}

let ipN = 0;
/** A fresh /24 per caller so Tier 1 windows never leak between tests. */
function freshIp(): string {
  ipN += 1;
  return `10.${ipN >> 8}.${ipN & 255}.7`;
}

interface SetupCall {
  status: number;
  body: unknown;
  text: string;
}

async function postSetup(
  app: ReturnType<typeof createApp>,
  envObj: Env,
  payload: unknown,
  ip: string,
  origin: string | null = ORIGIN,
): Promise<SetupCall> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "CF-Connecting-IP": ip,
  };
  if (origin !== null) headers.Origin = origin;
  const res = await app.request(
    "https://vault.example/admin/setup",
    {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    },
    envObj,
  );
  const text = await res.text();
  let body: unknown = null;
  try {
    body = JSON.parse(text);
  } catch {
    body = null;
  }
  return { status: res.status, body, text };
}

async function resetAdmin(db: D1Database): Promise<void> {
  await db.exec(
    "UPDATE admin_state SET state = 'unsealed', setup_token_gen = NULL, " +
      "setup_fail_count = 0, setup_burned = 0, setup_last_fail_at = NULL, " +
      "admin_verifier_alg = NULL, admin_verifier_iterations = NULL, " +
      "admin_verifier_salt = NULL, admin_verifier_hash = NULL, sealed_at = NULL " +
      "WHERE id = 1;",
  );
  await db.exec("DELETE FROM admin_sessions;");
  await db.exec("DELETE FROM rate_counters;");
  await db.exec("DELETE FROM admin_audit;");
}

/** Seal-shaped row with dummy verifier bytes: for paths that never verify. */
async function sealBySql(db: D1Database): Promise<void> {
  await db.exec(
    "UPDATE admin_state SET state = 'sealed', admin_verifier_alg = 'pbkdf2-sha256', " +
      "admin_verifier_iterations = 600000, admin_verifier_salt = randomblob(32), " +
      "admin_verifier_hash = randomblob(32), sealed_at = 1759000000000000, " +
      "setup_fail_count = 0 WHERE id = 1;",
  );
}

/**
 * Recovery-shaped row. The schema only allows `recovering` beside a stored
 * verifier (a never-sealed install re-arms through the unsealed adoption
 * instead), so recovering rows always carry dummy verifier bytes here.
 */
async function recoverBySql(db: D1Database, gen: string): Promise<void> {
  await db
    .prepare(
      "UPDATE admin_state SET state = 'recovering', setup_token_gen = ?1, " +
        "admin_verifier_alg = 'pbkdf2-sha256', admin_verifier_iterations = 600000, " +
        "admin_verifier_salt = randomblob(32), admin_verifier_hash = randomblob(32) WHERE id = 1;",
    )
    .bind(gen)
    .run();
}

async function auditCount(db: D1Database, event: string): Promise<number> {
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM admin_audit WHERE event = ?1;")
    .bind(event)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

async function failCount(db: D1Database): Promise<number> {
  const row = await db
    .prepare("SELECT setup_fail_count AS n, setup_burned AS b FROM admin_state WHERE id = 1;")
    .first<{ n: number; b: number }>();
  return row?.n ?? -1;
}

const app = createApp();
const db = () => (env as Env).DB;

beforeAll(async () => {
  await applySqlScript(db(), migration0001);
  await applySqlScript(db(), migration0002);
});

beforeEach(async () => {
  resetFallbackForTests();
  clearFallbackLimits();
  await resetAdmin(db());
});

describe("setup seal and session", () => {
  it("seals once: page, 200, then every setup path is a bare 404", async () => {
    const e = testEnv();
    const page = await app.request("https://vault.example/admin/setup", {}, e);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("Set up admin access");

    const sealed = await postSetup(
      app,
      e,
      {
        code: TOKEN,
        passphrase: PASS,
        confirm: PASS,
      },
      freshIp(),
    );
    expect(sealed.status).toBe(200);

    for (const again of [
      await postSetup(app, e, { code: TOKEN, passphrase: PASS }, freshIp()),
      await postSetup(
        app,
        testEnv({ ADMIN_SETUP_TOKEN: undefined }),
        {
          code: TOKEN,
          passphrase: PASS,
        },
        freshIp(),
      ),
    ]) {
      expect(again.status).toBe(404);
      expect(again.text).toBe(JSON.stringify({ error: "not_found" }));
    }
    const getAfter = await app.request("https://vault.example/admin/setup", {}, e);
    expect(getAfter.status).toBe(404);

    const loginPage = await app.request("https://vault.example/admin/login", {}, e);
    expect(loginPage.status).toBe(200);
    expect(await loginPage.text()).toContain("Sign in");
  }, 30_000);

  it("signs in, reads the session, keeps it alive, signs out", async () => {
    const e = testEnv();
    const ip = freshIp();
    expect((await postSetup(app, e, { code: TOKEN, passphrase: PASS }, ip)).status).toBe(200);

    const login = await app.request(
      "https://vault.example/admin/api/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: ORIGIN, "CF-Connecting-IP": ip },
        body: JSON.stringify({ passphrase: PASS }),
      },
      e,
    );
    expect(login.status).toBe(200);
    const setCookie = login.headers.get("Set-Cookie") ?? "";
    expect(setCookie).toContain("__Host-admin_session=");
    expect(setCookie).toContain("Secure");
    const { csrfToken } = (await login.json()) as { csrfToken: string };
    const cookie = setCookie.split(";")[0] ?? "";

    const authed = { Cookie: cookie, Origin: ORIGIN, "CF-Connecting-IP": ip };
    const session = await app.request(
      "https://vault.example/admin/api/session",
      { headers: authed },
      e,
    );
    expect(session.status).toBe(200);
    const t0 = (await session.json()) as { idleExpiresAt: number; absoluteExpiresAt: number };

    const keep = await app.request(
      "https://vault.example/admin/api/session/keepalive",
      {
        method: "POST",
        headers: { ...authed, "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        body: "{}",
      },
      e,
    );
    expect(keep.status).toBe(200);
    const t1 = (await keep.json()) as { idleExpiresAt: number; absoluteExpiresAt: number };
    expect(t1.idleExpiresAt).toBeGreaterThanOrEqual(t0.idleExpiresAt);
    expect(t1.absoluteExpiresAt).toBe(t0.absoluteExpiresAt);

    const diag = await app.request(
      "https://vault.example/admin/api/diagnostics",
      { headers: authed },
      e,
    );
    expect(diag.status).toBe(200);
    const report = (await diag.json()) as { rows: Array<{ id: string }> };
    expect(report.rows.map((r) => r.id)).toContain("admin-setup");

    const out = await app.request(
      "https://vault.example/admin/api/signout",
      {
        method: "POST",
        headers: { ...authed, "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
        body: "{}",
      },
      e,
    );
    expect(out.status).toBe(200);
    const after = await app.request(
      "https://vault.example/admin/api/session",
      { headers: authed },
      e,
    );
    expect(after.status).toBe(401);

    // Every admin response carries no-store and frame-ancestors 'none'.
    for (const res of [login, session, keep, diag, out]) {
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(res.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
    }
  }, 30_000);
});

describe("five wrong codes burn the token", () => {
  it("attemptsLeft counts down, the 5th disables, the 6th is a 404", async () => {
    const e = testEnv();
    const ip = freshIp();
    for (let k = 0; k < 4; k += 1) {
      const r = await postSetup(app, e, { code: WRONG[k % WRONG.length], passphrase: PASS }, ip);
      expect(r.status).toBe(401);
      expect(r.body).toMatchObject({ error: "wrong_code", attemptsLeft: 4 - k });
    }
    const fifth = await postSetup(app, e, { code: WRONG[0], passphrase: PASS }, ip);
    expect(fifth.status).toBe(401);
    expect(fifth.body).toMatchObject({ error: "setup_disabled" });

    const sixth = await postSetup(app, e, { code: WRONG[0], passphrase: PASS }, ip);
    expect(sixth.status).toBe(404);
    expect(sixth.text).toBe(JSON.stringify({ error: "not_found" }));

    expect(await failCount(db())).toBe(5);
    expect(await auditCount(db(), "setup_failed")).toBe(4);
    expect(await auditCount(db(), "setup_disabled")).toBe(1);

    const getAfter = await app.request("https://vault.example/admin/setup", {}, e);
    expect(getAfter.status).toBe(404);
  });

  it("parallel tries get distinct counts (reserve-then-compare)", async () => {
    const e = testEnv();
    const ip = freshIp();
    const outs = await Promise.all(
      WRONG.map((code) => postSetup(app, e, { code, passphrase: PASS }, ip)),
    );
    expect(outs.every((o) => o.status === 401)).toBe(true);
    const lefts = outs.map((o) => (o.body as { attemptsLeft: number }).attemptsLeft).sort();
    expect(lefts).toEqual([2, 3, 4]);
  });
});

describe("S7: the 404 is identical for every cause and writes nothing", () => {
  it("no secret, sealed, burned and stale generation answer byte-identical 404s", async () => {
    const e = testEnv();
    const payload = { code: TOKEN, passphrase: PASS };

    const noSecret = await postSetup(
      app,
      testEnv({ ADMIN_SETUP_TOKEN: undefined }),
      payload,
      freshIp(),
    );
    expect(noSecret.status).toBe(404);

    await sealBySql(db());
    const sealed = await postSetup(app, e, payload, freshIp());
    expect(sealed.status).toBe(404);

    await resetAdmin(db());
    for (let k = 0; k < 5; k += 1) {
      await postSetup(app, e, { code: WRONG[0], passphrase: PASS }, freshIp());
    }
    const burned = await postSetup(app, e, payload, freshIp());
    expect(burned.status).toBe(404);

    await resetAdmin(db());
    await recoverBySql(db(), "dead");
    const stale = await postSetup(app, e, payload, freshIp());
    expect(stale.status).toBe(404);

    for (const r of [noSecret, sealed, burned, stale]) {
      expect(r.text).toBe(noSecret.text);
    }
    // Nothing was written on any 404 path.
    expect(await auditCount(db(), "setup_failed")).toBe(0);
    expect(await auditCount(db(), "setup_disabled")).toBe(0);
    expect(await failCount(db())).toBe(0);
  });
});

describe("A-1: passphrase rules run in admission, in every state", () => {
  it("same 400 unsealed, sealed and recovering — never a reservation", async () => {
    const e = testEnv();
    for (const setupState of ["unsealed", "sealed", "recovering"] as const) {
      await resetAdmin(db());
      if (setupState === "sealed") await sealBySql(db());
      if (setupState === "recovering") await recoverBySql(db(), "dead");
      for (const bad of ["short", `${"x".repeat(1021)}€€`]) {
        const r = await postSetup(app, e, { code: TOKEN, passphrase: bad }, freshIp());
        expect(r.status).toBe(400);
        expect(r.body).toMatchObject({ error: expect.stringMatching(/passphrase/) });
      }
      const mismatch = await postSetup(
        app,
        e,
        { code: TOKEN, passphrase: PASS, confirm: "other passphrase entirely here" },
        freshIp(),
      );
      expect(mismatch.status).toBe(400);
      expect(mismatch.body).toMatchObject({ error: "passphrase_mismatch" });
      expect(await failCount(db())).toBe(0);
      expect(await auditCount(db(), "setup_failed")).toBe(0);
    }
  });
});

describe("A-5: admission pre-checks run before any reservation or counter", () => {
  it("missing/wrong Origin, SFS and Content-Type refuse without state change", async () => {
    const e = testEnv();
    const payload = { code: WRONG[0], passphrase: PASS };

    expect((await postSetup(app, e, payload, freshIp(), null)).status).toBe(403);
    expect((await postSetup(app, e, payload, freshIp(), null)).body as object).toMatchObject({
      reason: "csrf",
    });
    const wrongOrigin = await postSetup(app, e, payload, freshIp(), "https://evil.example");
    expect(wrongOrigin.status).toBe(403);
    expect(wrongOrigin.body).toMatchObject({ reason: "origin" });

    const badCt = await app.request(
      "https://vault.example/admin/setup",
      {
        method: "POST",
        headers: { Origin: ORIGIN, "CF-Connecting-IP": freshIp(), "Content-Type": "text/plain" },
        body: JSON.stringify(payload),
      },
      e,
    );
    expect(badCt.status).toBe(403);

    const sfs = await app.request(
      "https://vault.example/admin/setup",
      {
        method: "POST",
        headers: {
          Origin: ORIGIN,
          "CF-Connecting-IP": freshIp(),
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "cross-site",
        },
        body: JSON.stringify(payload),
      },
      e,
    );
    expect(sfs.status).toBe(403);

    expect(await failCount(db())).toBe(0);
    expect(await auditCount(db(), "setup_failed")).toBe(0);
  });

  it("login pre-checks refuse before the state read", async () => {
    const e = testEnv();
    const res = await app.request(
      "https://vault.example/admin/api/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": freshIp() },
        body: JSON.stringify({ passphrase: PASS }),
      },
      e,
    );
    expect(res.status).toBe(403);
    expect(await auditCount(db(), "login_failed")).toBe(0);
  });
});

describe("A-4: sign-in states", () => {
  it("unsealed and recovering refuse without touching counters or the KDF", async () => {
    const e = testEnv();
    const login = () =>
      app.request(
        "https://vault.example/admin/api/login",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: ORIGIN,
            "CF-Connecting-IP": freshIp(),
          },
          body: JSON.stringify({ passphrase: PASS }),
        },
        e,
      );

    const notSetUp = await login();
    expect(notSetUp.status).toBe(403);
    expect(await notSetUp.json()).toMatchObject({ state: "not_set_up" });

    await recoverBySql(db(), "dead");
    const recovering = await login();
    expect(recovering.status).toBe(403);
    expect(await recovering.json()).toMatchObject({ state: "recovering" });

    expect(
      await db().prepare("SELECT COUNT(*) AS n FROM rate_counters;").bind().first<{ n: number }>(),
    ).toMatchObject({ n: 0 });
    expect(await auditCount(db(), "login_failed")).toBe(0);
  });
});

describe("login throttle and KDF order", () => {
  it("wrong passphrase 401s and increments the per-prefix counter", async () => {
    const e = testEnv();
    const ip = freshIp();
    await sealBySql(db());

    const wrong = await app.request(
      "https://vault.example/admin/api/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: ORIGIN, "CF-Connecting-IP": ip },
        body: JSON.stringify({ passphrase: "wrong passphrase entirely here yes" }),
      },
      e,
    );
    expect(wrong.status).toBe(401);

    const { prefixKey } = await throttleKeys(ip);
    const row = await db()
      .prepare("SELECT count AS c FROM rate_counters WHERE key = ?1;")
      .bind(prefixKey)
      .first<{ c: number }>();
    expect(row?.c).toBe(1);
    expect(await auditCount(db(), "login_failed")).toBe(1);
  });

  it("a set delay answers 429 with Retry-After and clears on success", async () => {
    const e = testEnv();
    expect((await postSetup(app, e, { code: TOKEN, passphrase: PASS }, freshIp())).status).toBe(
      200,
    );
    const ip = freshIp();
    const { prefixKey } = await throttleKeys(ip);
    const nowUs = Date.now() * 1000;
    await db()
      .prepare(
        "INSERT INTO rate_counters (key, window_start, count, delay_until) VALUES (?1, ?2, 6, ?3);",
      )
      .bind(prefixKey, nowUs, nowUs + 60_000_000)
      .run();

    const refused = await app.request(
      "https://vault.example/admin/api/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: ORIGIN, "CF-Connecting-IP": ip },
        body: JSON.stringify({ passphrase: PASS }),
      },
      e,
    );
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(await auditCount(db(), "login_throttled")).toBe(1);

    await db().prepare("DELETE FROM rate_counters WHERE key = ?1;").bind(prefixKey).run();
    const ok = await app.request(
      "https://vault.example/admin/api/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: ORIGIN, "CF-Connecting-IP": ip },
        body: JSON.stringify({ passphrase: PASS }),
      },
      e,
    );
    expect(ok.status).toBe(200);
    expect(await auditCount(db(), "login_ok")).toBe(1);
  }, 30_000);

  it("missing AUTH_KEK fails closed with 503", async () => {
    const e = testEnv({ AUTH_KEK: undefined });
    await sealBySql(db());
    const res = await app.request(
      "https://vault.example/admin/api/login",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: ORIGIN,
          "CF-Connecting-IP": freshIp(),
        },
        body: JSON.stringify({ passphrase: PASS }),
      },
      e,
    );
    expect(res.status).toBe(503);
  });
});

describe("CSRF and Origin on session routes (R9 AT-46)", () => {
  it("keepalive and signout need the synchronizer token and the configured origin", async () => {
    const e = testEnv();
    const ip = freshIp();
    expect((await postSetup(app, e, { code: TOKEN, passphrase: PASS }, ip)).status).toBe(200);
    const login = await app.request(
      "https://vault.example/admin/api/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: ORIGIN, "CF-Connecting-IP": ip },
        body: JSON.stringify({ passphrase: PASS }),
      },
      e,
    );
    const cookie = (login.headers.get("Set-Cookie") ?? "").split(";")[0] ?? "";
    const { csrfToken } = (await login.json()) as { csrfToken: string };
    const base = { Cookie: cookie, "CF-Connecting-IP": ip, "Content-Type": "application/json" };

    const noCsrf = await app.request(
      "https://vault.example/admin/api/session/keepalive",
      {
        method: "POST",
        headers: { ...base, Origin: ORIGIN },
        body: "{}",
      },
      e,
    );
    expect(noCsrf.status).toBe(403);

    const wrongCsrf = await app.request(
      "https://vault.example/admin/api/session/keepalive",
      {
        method: "POST",
        headers: {
          ...base,
          Origin: ORIGIN,
          "X-CSRF-Token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        },
        body: "{}",
      },
      e,
    );
    expect(wrongCsrf.status).toBe(403);

    const wrongOrigin = await app.request(
      "https://vault.example/admin/api/session/keepalive",
      {
        method: "POST",
        headers: { ...base, Origin: "https://evil.example", "X-CSRF-Token": csrfToken },
        body: "{}",
      },
      e,
    );
    expect(wrongOrigin.status).toBe(403);
    expect(await wrongOrigin.json()).toMatchObject({ reason: "origin" });

    const ok = await app.request(
      "https://vault.example/admin/api/session/keepalive",
      {
        method: "POST",
        headers: { ...base, Origin: ORIGIN, "X-CSRF-Token": csrfToken },
        body: "{}",
      },
      e,
    );
    expect(ok.status).toBe(200);

    // Reading the session never extends it (A-3 c).
    const s1 = (await (
      await app.request("https://vault.example/admin/api/session", { headers: base }, e)
    ).json()) as { idleExpiresAt: number };
    const s2 = (await (
      await app.request("https://vault.example/admin/api/session", { headers: base }, e)
    ).json()) as { idleExpiresAt: number };
    expect(s2.idleExpiresAt).toBe(s1.idleExpiresAt);
  }, 30_000);
});

describe("host comes from config, never the request (A-6, S9)", () => {
  it("a forged Host is ignored: the right Origin still works, pages name the config", async () => {
    const e = testEnv();
    const page = await app.request("https://evil.example/admin/login", {}, e);
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain(HOST);
    expect(html).not.toContain("evil.example");

    const setup = await postSetup(app, e, { code: TOKEN, passphrase: PASS }, freshIp());
    expect(setup.status).toBe(200);
  }, 30_000);
});

describe("OSV-CONFIG-004: Origin matches the origin parsed from DOMAIN", () => {
  it.each([
    ["https origin", "https://vault.example", "https://vault.example", "vault.example"],
    [
      "https origin with a subpath",
      "https://example.com/vault",
      "https://example.com",
      "example.com",
    ],
    ["local dev", "http://localhost:8787", "http://localhost:8787", "localhost:8787"],
  ])(
    "%s: setup seals and pages name the host",
    async (_name, domain, origin, host) => {
      const e = testEnv({ DOMAIN: domain });
      const page = await app.request(`${origin}/admin/setup`, {}, e);
      expect(page.status).toBe(200);
      const html = await page.text();
      expect(html).toContain(host);
      expect(html).not.toContain("unknown");

      const setup = await postSetup(app, e, { code: TOKEN, passphrase: PASS }, freshIp(), origin);
      expect(setup.status).toBe(200);
    },
    30_000,
  );

  it.each([
    ["scheme differs", "http://localhost:8787", "https://localhost:8787"],
    ["port differs", "http://localhost:8787", "http://localhost:8788"],
    ["path is not part of the origin", "https://example.com/vault", "https://example.com/vault"],
    ["host differs", "https://example.com/vault", "https://vault.example"],
  ])("%s: 403 origin before any counter", async (_name, domain, origin) => {
    const e = testEnv({ DOMAIN: domain });
    const res = await postSetup(app, e, { code: WRONG[0], passphrase: PASS }, freshIp(), origin);
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ reason: "origin" });
    expect(await failCount(db())).toBe(0);
  });

  it.each([
    ["bare host", "vault.example"],
    ["unset", undefined],
    ["empty", ""],
    ["unsupported scheme", "ftp://vault.example"],
    ["multiple path segments", "https://vault.example/x/y"],
    ["not a URL", "not a url"],
    ["credentials", "https://user:password@vault.example"],
    ["query", "https://vault.example?query=1"],
    ["fragment", "https://vault.example#fragment"],
    ["trailing slash after prefix", "https://vault.example/vault/"],
  ])("invalid DOMAIN (%s) fails closed with 403 origin", async (_name, domain) => {
    const e = testEnv({ DOMAIN: domain });
    const res = await postSetup(app, e, { code: TOKEN, passphrase: PASS }, freshIp(), ORIGIN);
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ reason: "origin" });
    expect(await failCount(db())).toBe(0);
  });
});

describe("a path-prefixed DOMAIN works through the Worker edge", () => {
  const BASE = "https://example.com/vault";
  const edge = (e: Env, url: string, init?: RequestInit) =>
    worker.fetch(new Request(url, init), e, createExecutionContext());

  it("serves prefixed pages and assets, seals at the prefixed setup path, 404s unprefixed", async () => {
    const e = testEnv({ DOMAIN: BASE });

    const login = await edge(e, `${BASE}/admin/login`);
    expect(login.status).toBe(200);
    expect(await login.text()).toContain(`${BASE}/admin/setup`);

    const page = await edge(e, `${BASE}/admin/setup`);
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('data-base="/vault"');
    expect(html).toContain('src="/vault/admin/app.js"');
    expect(html).toContain('href="/vault/admin/styles.css"');

    const js = await edge(e, `${BASE}/admin/app.js`);
    expect(js.status).toBe(200);
    expect(js.headers.get("Content-Type")).toContain("text/javascript");

    expect((await edge(e, "https://example.com/admin/setup")).status).toBe(404);

    const sealed = await edge(e, `${BASE}/admin/setup`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": freshIp(),
        Origin: "https://example.com",
      },
      body: JSON.stringify({ code: TOKEN, passphrase: PASS, confirm: PASS }),
    });
    expect(sealed.status).toBe(200);
  }, 30_000);

  it("local http DOMAIN: guidance names the http setup address", async () => {
    const e = testEnv({ DOMAIN: "http://localhost:8787" });
    const login = await edge(e, "http://localhost:8787/admin/login");
    expect(login.status).toBe(200);
    const html = await login.text();
    expect(html).toContain("http://localhost:8787/admin/setup");
    expect(html).not.toContain("https://localhost");
  });
});

describe("canary: the token and roots never appear in served output", () => {
  it("pages, bundle and API bodies are free of secret values", async () => {
    const e = testEnv({ ADMIN_SETUP_TOKEN: TOKEN });
    for (const path of ["/admin/setup", "/admin/login", "/admin/app.js", "/admin/styles.css"]) {
      const res = await app.request(`https://vault.example${path}`, {}, e);
      expect(await res.text()).not.toContain(TOKEN);
    }
    const bad = await postSetup(app, e, { code: WRONG[0], passphrase: PASS }, freshIp());
    expect(bad.text).not.toContain(TOKEN);
    expect(bad.text).not.toContain(KEK);
  });
});

async function postLogin(e: Env, passphrase: string, ip: string): Promise<Response> {
  return app.request(
    "https://vault.example/admin/api/login",
    {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: ORIGIN, "CF-Connecting-IP": ip },
      body: JSON.stringify({ passphrase }),
    },
    e,
  );
}

async function throttleKeys(
  ip: string,
): Promise<{ prefixKey: Uint8Array; ceilingKey: Uint8Array }> {
  const parsed = parseRoot(KEK);
  if (!parsed) throw new Error("bad test KEK");
  const sub = await deriveSubKey(parsed, "auth-kek:throttle-hmac:v1");
  const prefix = `${ip.split(".").slice(0, 3).join(".")}.0/24`;
  return {
    prefixKey: await throttleRowKey(sub, "admin-login", "admin", prefix),
    ceilingKey: await throttleRowKey(sub, "admin-login", "admin", "global"),
  };
}

describe("login throttle counts before the KDF (atomic)", () => {
  it("20 concurrent attempts serialize with exact counts and distinct pre-states", async () => {
    const e = testEnv();
    const { prefixKey, ceilingKey } = await throttleKeys(freshIp());
    const now = Date.now() * 1000;
    const pres = await Promise.all(
      Array.from({ length: 20 }, () => recordLoginAttempt(e, prefixKey, ceilingKey, now)),
    );
    // Every attempt saw a distinct predecessor: no lost update.
    expect(pres.map((p) => p.prefix?.count ?? 0).sort((a, b) => a - b)).toEqual(
      Array.from({ length: 20 }, (_, i) => i),
    );
    expect((await readCounter(e, prefixKey))?.count).toBe(20);
    expect((await readCounter(e, ceilingKey))?.count).toBe(20);
  });

  it("20 wrong logins from one prefix leave count = 20 with past-threshold 429s", async () => {
    const e = testEnv();
    await sealBySql(db());
    const ip = freshIp();
    const statuses: number[] = [];
    for (let k = 0; k < 20; k += 1) {
      resetFallbackForTests();
      statuses.push((await postLogin(e, "wrong passphrase entirely here yes", ip)).status);
    }
    const n401 = statuses.filter((s) => s === 401).length;
    const n429 = statuses.filter((s) => s === 429).length;
    expect(n401 + n429).toBe(20);
    expect(n401).toBeGreaterThanOrEqual(1);
    expect(n429).toBeGreaterThanOrEqual(1);

    const { prefixKey, ceilingKey } = await throttleKeys(ip);
    expect((await readCounter(e, prefixKey))?.count).toBe(20);
    expect((await readCounter(e, ceilingKey))?.count).toBe(20);
    // The 429s never reached the KDF (throttled, not failed); the 401s did.
    expect(await auditCount(db(), "login_failed")).toBe(n401);
    expect(await auditCount(db(), "login_throttled")).toBe(n429);

    // The live delay refuses even the right passphrase, with no KDF run.
    resetFallbackForTests();
    expect((await postLogin(e, PASS, ip)).status).toBe(429);
    expect(await auditCount(db(), "login_ok")).toBe(0);
  }, 30_000);

  it("the SQL ladder mirrors the policy delays rung for rung", async () => {
    const e = testEnv();
    const { prefixKey } = await throttleKeys(freshIp());
    const ceilingKey = crypto.getRandomValues(new Uint8Array(32));
    const backoff = [
      0, 0, 0, 0, 0, 0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 900, 900, 900, 900, 900,
    ];
    // Each modeled failure arrives after the previous delay expired, so it ran
    // the KDF and set the next rung (an attempt under a live delay is refused
    // pre-KDF and keeps the live delay — pinned below).
    let t = Date.now() * 1000;
    let liveUntil: number | null = null;
    for (let want = 1; want <= 20; want += 1) {
      await recordLoginAttempt(e, prefixKey, ceilingKey, t);
      const row = await readCounter(e, prefixKey);
      expect(row?.count).toBe(want);
      liveUntil = backoff[want] === 0 ? null : t + (backoff[want] ?? 0) * 1_000_000;
      expect(row?.delayUntil).toBe(liveUntil);
      t = (liveUntil ?? t) + 1;
    }
    // A refused attempt still counts but extends nothing.
    if (liveUntil === null) throw new Error("ladder test never set a delay");
    await recordLoginAttempt(e, prefixKey, ceilingKey, liveUntil - 1);
    const kept = await readCounter(e, prefixKey);
    expect(kept?.count).toBe(21);
    expect(kept?.delayUntil).toBe(liveUntil);
  });

  it("the ceiling trips at 50, keeps a live delay, and restarts stale windows", async () => {
    const e = testEnv();
    const prefixKey = crypto.getRandomValues(new Uint8Array(32));
    const ceilingKey = crypto.getRandomValues(new Uint8Array(32));
    const now = Date.now() * 1000;
    await db()
      .prepare(
        "INSERT INTO rate_counters (key, window_start, count, delay_until) VALUES (?1, ?2, 49, NULL);",
      )
      .bind(ceilingKey, now)
      .run();
    await recordLoginAttempt(e, prefixKey, ceilingKey, now);
    expect(await readCounter(e, ceilingKey)).toMatchObject({
      count: 50,
      delayUntil: now + 3_600_000_000,
    });

    // A live delay refuses (kept, not extended) while the count still climbs.
    const pre = await recordLoginAttempt(e, prefixKey, ceilingKey, now);
    expect(pre.ceiling?.delayUntil).toBe(now + 3_600_000_000);
    expect(await readCounter(e, ceilingKey)).toMatchObject({
      count: 51,
      delayUntil: now + 3_600_000_000,
    });

    // A window older than 24 h restarts instead of refusing.
    const staleKey = crypto.getRandomValues(new Uint8Array(32));
    await db()
      .prepare(
        "INSERT INTO rate_counters (key, window_start, count, delay_until) VALUES (?1, ?2, 50, NULL);",
      )
      .bind(staleKey, now - 25 * 3_600_000_000)
      .run();
    const restarted = await recordLoginAttempt(e, prefixKey, staleKey, now);
    expect(restarted.ceiling).toMatchObject({ count: 50, delayUntil: null });
    expect(await readCounter(e, staleKey)).toMatchObject({
      count: 1,
      windowStart: now,
      delayUntil: null,
    });
  });

  it("a burn write under a stale generation cannot burn the fresh one", async () => {
    const e = testEnv();
    await db().prepare("UPDATE admin_state SET setup_token_gen = 'gen-fresh' WHERE id = 1;").run();
    await recordSetupFailure(
      e,
      {
        id: crypto.randomUUID(),
        at: Date.now() * 1000,
        event: "setup_disabled",
        ipPrefix: null,
        detail: null,
      },
      "gen-stale",
      true,
    );
    const row = await db()
      .prepare("SELECT setup_token_gen AS g, setup_burned AS b FROM admin_state WHERE id = 1;")
      .first<{ g: string; b: number }>();
    expect(row).toMatchObject({ g: "gen-fresh", b: 0 });
    await recordSetupFailure(
      e,
      {
        id: crypto.randomUUID(),
        at: Date.now() * 1000,
        event: "setup_disabled",
        ipPrefix: null,
        detail: null,
      },
      "gen-fresh",
      true,
    );
    expect(
      await db()
        .prepare("SELECT setup_burned AS b FROM admin_state WHERE id = 1;")
        .first<{ b: number }>(),
    ).toMatchObject({ b: 1 });
  });
});

describe("GET /admin/setup follows the generation", () => {
  it("a fresh generation loads the page despite stale burned counters, then seals", async () => {
    const e = testEnv();
    for (let k = 0; k < 5; k += 1) {
      await postSetup(app, e, { code: WRONG[0], passphrase: PASS }, freshIp());
    }
    expect((await app.request("https://vault.example/admin/setup", {}, e)).status).toBe(404);

    const fresh = generateToken(crypto.getRandomValues(new Uint8Array(13)));
    const freshEnv = testEnv({ ADMIN_SETUP_TOKEN: fresh });
    const page = await app.request("https://vault.example/admin/setup", {}, freshEnv);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("Set up admin access");

    const sealed = await postSetup(app, freshEnv, { code: fresh, passphrase: PASS }, freshIp());
    expect(sealed.status).toBe(200);
  }, 30_000);

  it("recovering with a stale generation is a 404, with the written one a page", async () => {
    const e = testEnv();
    await recoverBySql(db(), "dead");
    expect((await app.request("https://vault.example/admin/setup", {}, e)).status).toBe(404);

    await resetAdmin(db());
    await recoverBySql(db(), await generationHash(TOKEN));
    const page = await app.request("https://vault.example/admin/setup", {}, e);
    expect(page.status).toBe(200);

    // And the re-armed generation seals.
    const sealed = await postSetup(app, e, { code: TOKEN, passphrase: PASS }, freshIp());
    expect(sealed.status).toBe(200);
  }, 30_000);
});

describe("setup subpaths and malformed secrets", () => {
  it("canonical /admin/setup* shapes answer the byte-identical S7 404 with CSP", async () => {
    const e = testEnv();
    const ref = await postSetup(
      app,
      testEnv({ ADMIN_SETUP_TOKEN: undefined }),
      {
        code: TOKEN,
        passphrase: PASS,
      },
      freshIp(),
    );
    expect(ref.status).toBe(404);
    for (const res of [
      await app.request("https://vault.example/admin/setup/anything", {}, e),
      await app.request("https://vault.example/admin/setup", { method: "PUT" }, e),
      await app.request("https://vault.example/admin/setup", { method: "PATCH" }, e),
      await app.request("https://vault.example/admin/setup", { method: "DELETE" }, e),
      await app.request("https://vault.example/admin/setup", { method: "OPTIONS" }, e),
    ]) {
      expect(res.status).toBe(404);
      expect(await res.text()).toBe(ref.text);
      expect(res.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
      expect(res.headers.get("Cache-Control")).toBe("no-store");
    }
  });

  it("a non-canonical /admin/setup path gets the generic admission 400, identically in every state", async () => {
    // Admission step 3 rejects the trailing slash before any state read, so
    // this answers 400 — not S7 — but reveals nothing: status, body and D1
    // writes are identical sealed or unsealed.
    const e = testEnv();
    const unsealedRes = await app.request("https://vault.example/admin/setup/", {}, e);
    expect(unsealedRes.status).toBe(400);
    const unsealedText = await unsealedRes.text();
    expect(JSON.parse(unsealedText)).toMatchObject({ error: "bad_request" });

    await sealBySql(db());
    const sealedRes = await app.request("https://vault.example/admin/setup/", {}, e);
    expect(sealedRes.status).toBe(400);
    expect(await sealedRes.text()).toBe(unsealedText);

    expect(await failCount(db())).toBe(0);
    expect(await auditCount(db(), "login_failed")).toBe(0);
  });

  it("a malformed configured secret fails closed as S7 and writes nothing", async () => {
    const e = testEnv({ ADMIN_SETUP_TOKEN: "short" });
    const bad = await postSetup(app, e, { code: TOKEN, passphrase: PASS }, freshIp());
    expect(bad.status).toBe(404);
    expect(bad.text).toBe(JSON.stringify({ error: "not_found" }));
    expect((await app.request("https://vault.example/admin/setup", {}, e)).status).toBe(404);
    expect(await failCount(db())).toBe(0);
    expect(await auditCount(db(), "setup_failed")).toBe(0);
  });
});

describe("keepalive writes last_seen_at at most once a minute", () => {
  it("two keepalives slide the idle timer but keep last_seen_at", async () => {
    const e = testEnv();
    const ip = freshIp();
    expect((await postSetup(app, e, { code: TOKEN, passphrase: PASS }, ip)).status).toBe(200);
    const login = await postLogin(e, PASS, ip);
    expect(login.status).toBe(200);
    const cookie = (login.headers.get("Set-Cookie") ?? "").split(";")[0] ?? "";
    const { csrfToken } = (await login.json()) as { csrfToken: string };
    const headers = {
      Cookie: cookie,
      Origin: ORIGIN,
      "CF-Connecting-IP": ip,
      "Content-Type": "application/json",
      "X-CSRF-Token": csrfToken,
    };
    const keep = () =>
      app.request(
        "https://vault.example/admin/api/session/keepalive",
        {
          method: "POST",
          headers,
          body: "{}",
        },
        e,
      );
    expect((await keep()).status).toBe(200);
    const first = await db()
      .prepare("SELECT last_seen_at AS seen, idle_expires_at AS idle FROM admin_sessions;")
      .first<{ seen: number; idle: number }>();
    expect((await keep()).status).toBe(200);
    const second = await db()
      .prepare("SELECT last_seen_at AS seen, idle_expires_at AS idle FROM admin_sessions;")
      .first<{ seen: number; idle: number }>();
    expect(second?.seen).toBe(first?.seen);
    expect(second?.idle).toBeGreaterThanOrEqual(first?.idle ?? 0);
  }, 30_000);
});
