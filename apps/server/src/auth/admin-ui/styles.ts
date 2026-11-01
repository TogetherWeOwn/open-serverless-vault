// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin UI stylesheet (`/admin/styles.css`, UX `admin-bootstrap-ux` §4.1).
 *
 * One column, at most 32 rem for forms, reflows at 320 px, holds at 200%
 * zoom. Visible focus ring (3:1), 4.5:1 text, icon-plus-text problem rows
 * (colour is never the only signal), 32 px targets (44 px on touch),
 * `prefers-reduced-motion` respected (no spinner; the busy state is text).
 * System font stack only: no third-party requests.
 */
export const STYLES_CSS = `:root {
  color-scheme: light dark;
  --fg: #1a1a1a;
  --bg: #ffffff;
  --muted: #5a5a5a;
  --border: #767676;
  --error: #a10000;
  --focus: #005fcc;
  --banner: #f2f5ff;
}

@media (prefers-color-scheme: dark) {
  :root {
    --fg: #f0f0f0;
    --bg: #141414;
    --muted: #b5b5b5;
    --border: #9a9a9a;
    --error: #ff9d9d;
    --focus: #7fb3ff;
    --banner: #1e2740;
  }
}

* { box-sizing: border-box; }

body {
  margin: 0 auto;
  max-width: 44rem;
  padding: 1rem;
  background: var(--bg);
  color: var(--fg);
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.5;
}

.skip {
  position: absolute;
  left: -9999px;
}

.skip:focus {
  left: 1rem;
  top: 1rem;
  background: var(--bg);
  padding: 0.5rem 1rem;
  outline: 3px solid var(--focus);
}

header {
  display: flex;
  gap: 1rem;
  align-items: center;
  border-bottom: 2px solid var(--border);
  padding-bottom: 0.5rem;
  margin-bottom: 1rem;
}

.brand { font-weight: bold; }
.who { margin-left: auto; }

main { max-width: 32rem; }

footer {
  margin-top: 2rem;
  border-top: 1px solid var(--border);
  padding-top: 0.5rem;
  color: var(--muted);
  font-size: 0.9rem;
}

h1 { font-size: 1.5rem; }

.field { margin: 1rem 0; }

label, .row-label {
  display: block;
  font-weight: bold;
  margin-bottom: 0.25rem;
}

.hint {
  margin: 0.25rem 0;
  color: var(--muted);
  font-size: 0.9rem;
}

input[type="text"], input[type="password"] {
  display: block;
  width: 100%;
  min-height: 2.75rem;
  padding: 0.5rem;
  font-size: 1rem;
  font-family: ui-monospace, monospace;
  letter-spacing: 0.08em;
  border: 2px solid var(--border);
  border-radius: 0.25rem;
  background: var(--bg);
  color: var(--fg);
  overflow-wrap: anywhere;
}

input[aria-invalid="true"] { border-color: var(--error); }

button {
  min-height: 2.75rem;
  min-width: 2.75rem;
  padding: 0.5rem 1.25rem;
  font-size: 1rem;
  border: 2px solid var(--border);
  border-radius: 0.25rem;
  background: var(--bg);
  color: var(--fg);
  cursor: pointer;
}

@media (pointer: coarse) {
  button, input[type="text"], input[type="password"] { min-height: 3.25rem; }
}

button:disabled { opacity: 0.6; cursor: wait; }

:focus-visible {
  outline: 3px solid var(--focus);
  outline-offset: 2px;
}

.error { color: var(--error); font-weight: bold; }

.summary {
  border: 2px solid var(--error);
  border-radius: 0.25rem;
  padding: 0.75rem 1rem;
  margin: 1rem 0;
}

.summary[role="alert"] { border-width: 3px; }

.warning {
  border-left: 4px solid var(--border);
  padding-left: 0.75rem;
}

#banner p, #banner:empty { margin: 0; }

#banner {
  background: var(--banner);
  border-radius: 0.25rem;
  padding: 0.75rem 1rem;
  margin: 1rem 0;
}

#banner:empty { display: none; }

dl#rows { display: grid; grid-template-columns: auto 1fr; gap: 0.25rem 1rem; }
dl#rows dt { font-weight: bold; }
dl#rows dd { margin: 0; }
dd.needs-look::before { content: "⚠ "; }

dialog {
  border: 2px solid var(--border);
  border-radius: 0.5rem;
  padding: 1.5rem;
  max-width: 24rem;
  background: var(--bg);
  color: var(--fg);
}

dialog::backdrop { background: rgba(0, 0, 0, 0.5); }

.tip {
  margin-top: 2rem;
  color: var(--muted);
  font-size: 0.9rem;
}

@media (prefers-reduced-motion: reduce) {
  * { animation: none !important; transition: none !important; }
}
`;
