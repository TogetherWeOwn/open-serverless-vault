// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin UI static guarantees: no secret-shaped strings in the served bundle,
 * no imports (the bundle must stay dependency-free and vault-crypto-free),
 * and the copy spot-checks from the QA table (UX `admin-bootstrap-ux` §6).
 */
import { describe, expect, it } from "vitest";
import { APP_JS } from "../../src/auth/admin-ui/app-js";
import {
  diagnosticsPage,
  escapeHtml,
  loginPage,
  notSetUpPage,
  recoveringPage,
  setupPage,
} from "../../src/auth/admin-ui/pages";
import { STYLES_CSS } from "../../src/auth/admin-ui/styles";

const SECRET_PATTERNS = [
  "ADMIN_SETUP_TOKEN",
  "AUTH_KEK",
  "JWT_KEY_WRAP",
  "PRELOGIN_KEY",
  "admin-csrf",
  "pbkdf2",
  "deriveBits",
];

describe("bundle independence (AT-35)", () => {
  it("ships no imports and no vault crypto", () => {
    expect(APP_JS).not.toMatch(/\bimport\b/);
    expect(APP_JS).not.toContain("deriveBits");
    expect(APP_JS).not.toContain("subtle");
  });

  it("served assets hold no secret names or shapes", () => {
    for (const asset of [APP_JS, STYLES_CSS, setupPage("h"), loginPage("h")]) {
      for (const pattern of SECRET_PATTERNS) {
        expect(asset).not.toContain(pattern);
      }
    }
  });
});

describe("copy spot-checks", () => {
  it("setup carries the §3.1 field copy and warning", () => {
    const html = setupPage("vault.example");
    expect(html).toContain("20 letters and numbers");
    expect(html).toContain("one-time-code");
    expect(html).toContain("cannot open anyone's vault");
    expect(html).toContain("vault.example");
  });

  it("login answers the ?reason= banners and the closed-registration note", () => {
    expect(APP_JS).toContain("Setup is complete. Sign in with the passphrase you just chose.");
    expect(APP_JS).toContain("You're signed out.");
  });

  it("signposts name pnpm admin:recover, never a web re-arm", () => {
    for (const html of [notSetUpPage("h"), recoveringPage("h"), setupPage("h"), loginPage("h")]) {
      expect(html).toContain("pnpm admin:recover");
    }
    expect(APP_JS).not.toMatch(/re-arm|rearm/i);
  });

  it("burn copy names the terminal-only path (S6)", () => {
    expect(APP_JS).toContain("Five wrong setup codes were entered");
    expect(APP_JS).toContain("You can't turn setup back on from this page.");
  });
});

describe("host handling (A-6)", () => {
  it("escapes the configured host and never reads request headers", () => {
    const html = setupPage('evil.example"><script>alert(1)</script>');
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("evil.example");
    expect(escapeHtml("&<>\"'")).toBe("&amp;&lt;&gt;&quot;&#39;");
  });

  it("still-there dialog and session timers match §3.5", () => {
    const html = diagnosticsPage("h");
    expect(html).toContain("still-there");
    expect(html).toContain("Signed in as admin");
    expect(APP_JS).toContain("20 minutes");
    expect(APP_JS).toContain("8 hours");
  });
});
