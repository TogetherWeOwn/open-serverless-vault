// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Session cookie, CSRF derivation and client prefixes (ADR-008 §8.7).
 * Vectors double as the IPv6 and cookie edge cases from the QA table.
 */
import { describe, expect, it } from "vitest";
import {
  base64urlDecode,
  clientPrefix,
  deriveCsrfToken,
  expandIPv6,
  issueSession,
  parseSessionCookie,
  SESSION_ABSOLUTE_MS,
  SESSION_COOKIE,
  SESSION_IDLE_MS,
  serializeSessionCookie,
} from "../../src/auth/admin-session";

describe("session cookie", () => {
  it("round-trips a 32-byte secret and clears host-only", () => {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const header = serializeSessionCookie(secret);
    expect(header).toContain(`${SESSION_COOKIE}=`);
    expect(header).toContain("Path=/");
    expect(header).toContain("Secure");
    expect(header).toContain("HttpOnly");
    expect(header).toContain("SameSite=Strict");
    expect(header).not.toContain("Domain=");
    expect(parseSessionCookie(header)).toEqual(secret);
    const cleared = serializeSessionCookie(new Uint8Array(), { clear: true });
    expect(cleared).toContain("Max-Age=0");
  });

  it("takes the first match and refuses short secrets", () => {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    const pair = serializeSessionCookie(secret).split("=", 2)[1] ?? "";
    const value = pair.split(";")[0] ?? "";
    expect(parseSessionCookie(`${SESSION_COOKIE}=${value}; ${SESSION_COOKIE}=AAAA`)).toEqual(
      secret,
    );
    expect(parseSessionCookie(`${SESSION_COOKIE}=AAAA`)).toBe(null);
    expect(parseSessionCookie(null)).toBe(null);
    expect(parseSessionCookie("other=1")).toBe(null);
  });

  it("issues fresh secrets with 20-minute idle and 8-hour absolute", async () => {
    const a = await issueSession(1_000);
    const b = await issueSession(1_000);
    expect(a.secret).not.toEqual(b.secret);
    expect(a.idleExpiresAtMs).toBe(1_000 + SESSION_IDLE_MS);
    expect(a.absoluteExpiresAtMs).toBe(1_000 + SESSION_ABSOLUTE_MS);
    expect(SESSION_IDLE_MS).toBe(20 * 60 * 1_000);
    expect(SESSION_ABSOLUTE_MS).toBe(8 * 60 * 60 * 1_000);
  });
});

describe("CSRF synchronizer", () => {
  it("derives deterministically per secret and differs per session", async () => {
    const a = await issueSession(0);
    const again = await deriveCsrfToken(a.secret);
    expect(again).toBe(a.csrfToken);
    const b = await issueSession(0);
    expect(b.csrfToken).not.toBe(a.csrfToken);
  });

  it("decodes only well-formed base64url", () => {
    expect(base64urlDecode("!!!")).toBe(null);
    expect(base64urlDecode("")).toBe(null);
  });
});

describe("clientPrefix", () => {
  it("masks IPv4 to /24 and rejects junk octets", () => {
    expect(clientPrefix("203.0.113.7")).toBe("203.0.113.0/24");
    expect(clientPrefix("203.0.113.7, 70.41.3.20")).toBe("unknown");
    expect(clientPrefix("999.0.113.7")).toBe("unknown");
    expect(clientPrefix(null)).toBe("unknown");
    expect(clientPrefix("")).toBe("unknown");
  });

  it("masks IPv6 to /64", () => {
    expect(clientPrefix("2001:db8::1")).toBe("2001:db8:0:0::/64");
    expect(clientPrefix("2001:db8:abcd:0012::99")).toBe("2001:db8:abcd:12::/64");
    expect(clientPrefix("not-an-ip")).toBe("unknown");
  });

  it("expands edge forms or refuses them", () => {
    expect(expandIPv6("::")).toHaveLength(8);
    expect(expandIPv6("::ffff:192.0.2.1")).not.toBe(null);
    expect(expandIPv6("1::2::3")).toBe(null);
    expect(expandIPv6("fe80::1%eth0")).not.toBe(null);
  });
});
