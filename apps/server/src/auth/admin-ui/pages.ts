// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin page shells (UX `admin-bootstrap-ux` §3–§4).
 *
 * Copy source of record: every string below is quoted from the UX document
 * (§2–§5 ship verbatim). Placeholders look like `{host}` and are filled by
 * the server from the configured origin — never from the request `Host` or
 * `Origin` headers. No string is built by concatenation, and no secret,
 * code or passphrase ever enters a live region, a `title`, or the URL.
 *
 * Dependency-free: these templates reference `/admin/app.js` and
 * `/admin/styles.css` only (under the configured path prefix). No inline
 * script or style, so the admin CSP stays strict. The prefix reaches the
 * client through the `data-base` attribute on `<html>`. The bundle never
 * loads vault crypto (asserted by test).
 */

/**
 * Where the admin pages live, from the configured `DOMAIN` (never the
 * request): `host` names the server, `basePath` prefixes every admin URL the
 * page and its client use, and `setupUrl` is the absolute setup address the
 * guidance names.
 */
export interface PageSite {
  host: string;
  basePath: string;
  setupUrl: string;
}

/** Escape for interpolation into HTML text and attribute values. */
export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function frame(title: string, site: PageSite, body: string, signedIn: boolean): string {
  const h = escapeHtml(site.host);
  const b = escapeHtml(site.basePath);
  return `<!DOCTYPE html>
<html lang="en" data-base="${b}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} · Admin · ${h}</title>
<link rel="stylesheet" href="${b}/admin/styles.css">
<script src="${b}/admin/app.js" defer></script>
</head>
<body>
<a class="skip" href="#main">Skip to main content</a>
<header>
<span class="brand">Admin · ${h}</span>
${signedIn ? '<span class="who">Signed in as admin</span> <button type="button" id="signout" data-action="signout">Sign out</button>' : ""}
</header>
<main id="main" tabindex="-1">
${body}
</main>
<footer>
<p>Forgot the passphrase? Run <code>pnpm admin:recover</code> where you deploy this server.</p>
</footer>
</body>
</html>
`;
}

/** §3.1 Setup. Served only when the state is unsealed or recovering. */
export function setupPage(site: PageSite): string {
  return frame(
    "Set up admin access",
    site,
    `<div id="alerts" aria-live="off"></div>
<h1>Set up admin access</h1>
<p>You need the setup code from your deploy. If you are recovering access, this replaces the old admin passphrase.</p>
<form id="setup-form" novalidate>
<div id="error-summary" class="summary" hidden tabindex="-1"></div>
<div class="field">
<label for="code">Setup code</label>
<p class="hint" id="code-hint">20 letters and numbers. Spaces, dashes and lowercase are fine.</p>
<input id="code" name="code" type="text" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" inputmode="text" maxlength="40" aria-describedby="code-hint code-error" required>
<p class="error" id="code-error" hidden></p>
</div>
<div class="field">
<span class="row-label">Account</span>
<input type="text" value="admin" autocomplete="username" readonly tabindex="-1" aria-readonly="true" aria-label="Account">
</div>
<div class="field">
<label for="passphrase">Passphrase</label>
<p class="hint" id="passphrase-hint">At least 16 characters. A few random words work well.</p>
<input id="passphrase" name="passphrase" type="password" autocomplete="new-password" aria-describedby="passphrase-hint passphrase-error" required>
<button type="button" id="show-passphrase" aria-pressed="false" aria-label="Show passphrase">Show</button>
<p class="error" id="passphrase-error" hidden></p>
</div>
<div class="field">
<label for="confirm">Type it again</label>
<input id="confirm" name="confirm" type="password" autocomplete="new-password" aria-describedby="confirm-error" required>
<button type="button" id="show-confirm" aria-pressed="false" aria-label="Show passphrase again">Show</button>
<p class="error" id="confirm-error" hidden></p>
</div>
<p class="warning">This passphrase only opens the admin pages. It cannot open anyone's vault, and nobody can recover it for you. Save it in your password manager now.</p>
<button type="submit" id="setup-submit">Finish setup</button>
</form>`,
    false,
  );
}

/** §3.2 Sign in (sealed). The `?reason=` banner is rendered client-side. */
export function loginPage(site: PageSite): string {
  return frame(
    "Sign in",
    site,
    `<div id="banner" role="status"></div>
<h1>Sign in to admin</h1>
<form id="login-form" novalidate>
<div id="error-summary" class="summary" hidden tabindex="-1"></div>
<div class="field">
<span class="row-label">Account</span>
<input type="text" value="admin" autocomplete="username" readonly tabindex="-1" aria-readonly="true" aria-label="Account">
</div>
<div class="field">
<label for="passphrase">Passphrase</label>
<input id="passphrase" name="passphrase" type="password" autocomplete="current-password" aria-describedby="passphrase-error" required>
<button type="button" id="show-passphrase" aria-pressed="false" aria-label="Show passphrase">Show</button>
<p class="error" id="passphrase-error" hidden></p>
</div>
<button type="submit" id="login-submit">Sign in</button>
</form>`,
    false,
  );
}

/** §3.3 Not set up yet (sign-in page while unsealed). No form. */
export function notSetUpPage(site: PageSite): string {
  const u = escapeHtml(site.setupUrl);
  return frame(
    "Admin access isn't set up yet",
    site,
    `<h1>Admin access isn't set up yet</h1>
<p>Open ${u} and enter the setup code from your deploy.</p>
<p>If that page says &#34;Not found&#34;, the code was used up or disabled. Run <code>pnpm admin:recover</code> where you deploy this server to get a new one, or follow &#34;Recover admin access&#34; in the deploy guide.</p>`,
    false,
  );
}

/** §3.4 Recovery in progress (sign-in page while recovering). No form. */
export function recoveringPage(site: PageSite): string {
  const u = escapeHtml(site.setupUrl);
  return frame(
    "Admin sign-in is paused",
    site,
    `<h1>Admin sign-in is paused</h1>
<p>Someone ran the recovery command for this server. Finish recovery at ${u} with the new setup code, and choose a new passphrase there.</p>
<p>Didn't start a recovery? Only someone with access to this server's Cloudflare account can. Check who has access, change those credentials, then run <code>pnpm admin:recover</code> yourself to get a fresh code.</p>`,
    false,
  );
}

/** §3.5 Diagnostics shell (signed in). Rows render client-side from the API. */
export function diagnosticsPage(site: PageSite): string {
  return frame(
    "Diagnostics",
    site,
    `<div id="banner" role="status"></div>
<h1>Diagnostics <span id="summary" class="summary-line"></span></h1>
<dl id="rows"></dl>
<dialog id="still-there" aria-labelledby="still-there-title">
<h2 id="still-there-title">Still there?</h2>
<p>For safety you'll be signed out in <span id="still-count">60</span> seconds.</p>
<button type="button" id="stay" data-action="stay">Stay signed in</button>
<button type="button" id="leave" data-action="signout">Sign out</button>
</dialog>
<p class="tip">Tip: use a separate browser profile for admin work.</p>`,
    true,
  );
}
