// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin UI client (`/admin/app.js`, UX `admin-bootstrap-ux` §3–§4).
 *
 * Dependency-free on purpose: no imports, no vault crypto, no third-party
 * requests. The server asserts this (the bundle must not contain `import`,
 * and served assets must not contain secret patterns). Mirrors the server's
 * canonicalization exactly so typos never use up a try (§3.1); the server
 * re-checks everything before any reservation (A-1, A-5).
 */

/* eslint-disable no-console */

export const APP_JS = `(function () {
"use strict";

var CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function canonicalize(raw) {
  return raw.toUpperCase().replace(/[\\s-]+/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
}

function isCanonical(code) {
  if (code.length !== 20) return false;
  for (var i = 0; i < code.length; i += 1) {
    if (CROCKFORD.indexOf(code[i]) < 0) return false;
  }
  return true;
}

function $(id) { return document.getElementById(id); }

// The configured path prefix ("" for none), set by the server on <html>.
var BASE = document.documentElement.getAttribute("data-base") || "";

function setError(inputId, errorId, message) {
  var input = $(inputId);
  var err = $(errorId);
  if (!input || !err) return;
  if (!message) {
    err.hidden = true;
    err.textContent = "";
    input.removeAttribute("aria-invalid");
    return;
  }
  err.textContent = message;
  err.hidden = false;
  input.setAttribute("aria-invalid", "true");
}

function showSummary(messages) {
  var box = $("error-summary");
  if (!box) return;
  box.innerHTML = "";
  if (!messages || messages.length === 0) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  var title = document.title.replace(/^Error: /, "");
  document.title = "Error: " + title;
  var list = document.createElement("ul");
  messages.forEach(function (m) {
    var li = document.createElement("li");
    li.textContent = m;
    list.appendChild(li);
  });
  box.appendChild(list);
  box.focus();
}

function checkPassphrase(value) {
  var nfc = value.normalize("NFC");
  var points = Array.from(nfc).length;
  if (points < 16) {
    return "Use at least 16 characters. This one has " + points + ". This didn't use up a try.";
  }
  if (new TextEncoder().encode(nfc).length > 1024) {
    return "That's too long. Use at most 1,024 bytes (about 1,000 plain letters). This didn't use up a try.";
  }
  return null;
}

function wireShowToggle(buttonId, inputId) {
  var btn = $(buttonId);
  var input = $(inputId);
  if (!btn || !input) return;
  var timer = null;
  function mask() {
    input.type = "password";
    btn.textContent = "Show";
    btn.setAttribute("aria-pressed", "false");
    if (timer) { clearTimeout(timer); timer = null; }
  }
  btn.addEventListener("click", function () {
    if (input.type === "password") {
      input.type = "text";
      btn.textContent = "Hide";
      btn.setAttribute("aria-pressed", "true");
      timer = setTimeout(mask, 30000);
    } else {
      mask();
    }
  });
  window.addEventListener("blur", mask);
}

function busy(button, text) {
  button.disabled = true;
  button.dataset.label = button.textContent || "";
  button.textContent = text;
  var form = button.closest("form");
  if (form) form.setAttribute("aria-busy", "true");
}

function unbusy(button) {
  button.disabled = false;
  if (button.dataset.label) button.textContent = button.dataset.label;
  var form = button.closest("form");
  if (form) form.removeAttribute("aria-busy");
}

function originBlocked() {
  showSummary(["This page has to be opened at the configured address. Open it there and try again. Nothing was changed."]);
}

function stalePage() {
  showSummary(["That action was blocked for safety because this page is out of date. Reload the page and try again. Nothing was changed."]);
  var box = $("error-summary");
  if (!box) return;
  var btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = "Reload page";
  btn.addEventListener("click", function () { window.location.reload(); });
  box.appendChild(btn);
}

function unreachable() {
  showSummary(["Couldn't reach the server. Check your connection and try again. Nothing was changed."]);
}

function serverError() {
  showSummary(["Something went wrong on the server. Try again in a minute. If it keeps happening, check the diagnostics in your deploy logs."]);
}

async function postJson(path, body, csrf) {
  var headers = { "Content-Type": "application/json" };
  if (csrf) headers["X-CSRF-Token"] = csrf;
  var res = await fetch(BASE + path, { method: "POST", headers: headers, body: JSON.stringify(body || {}) });
  var data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  return { status: res.status, headers: res.headers, data: data };
}

function setupScreen() {
  var form = $("setup-form");
  if (!form) return;
  wireShowToggle("show-passphrase", "passphrase");
  wireShowToggle("show-confirm", "confirm");
  var codeInput = $("code");
  codeInput.addEventListener("blur", function () {
    var canon = canonicalize(codeInput.value);
    if (codeInput.value !== "" && !isCanonical(canon)) {
      setError("code", "code-error",
        canon.length !== 20
          ? "Setup codes have 20 letters and numbers. This one has " + canon.length + "."
          : "Setup codes don't use the letter U or symbols. Check the code from your deploy.");
    } else {
      setError("code", "code-error", null);
    }
  });
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    showSummary(null);
    setError("code", "code-error", null);
    setError("passphrase", "passphrase-error", null);
    setError("confirm", "confirm-error", null);
    var errors = [];
    var canon = canonicalize(codeInput.value);
    if (!isCanonical(canon)) {
      var msg = canon.length !== 20
        ? "Setup codes have 20 letters and numbers. This one has " + canon.length + "."
        : "Setup codes don't use the letter U or symbols. Check the code from your deploy.";
      setError("code", "code-error", msg);
      errors.push(msg);
    }
    var pass = $("passphrase").value;
    var passErr = checkPassphrase(pass);
    if (passErr) {
      setError("passphrase", "passphrase-error", passErr);
      errors.push(passErr);
    }
    if ($("confirm").value !== pass) {
      var mismatch = "The passphrases don't match. Type it again.";
      setError("confirm", "confirm-error", mismatch);
      errors.push(mismatch);
    }
    if (errors.length > 0) {
      showSummary(errors);
      return;
    }
    var submit = $("setup-submit");
    busy(submit, "Finishing setup…");
    try {
      var out = await postJson("/admin/setup", { code: canon, passphrase: pass, confirm: $("confirm").value });
      if (out.status === 200) {
        window.location.replace(BASE + "/admin/login?reason=setup-done");
        return;
      }
      if (out.status === 400 && out.data && out.data.message) {
        showSummary([out.data.message]);
        return;
      }
      if (out.status === 401 && out.data) {
        if (out.data.error === "setup_disabled") {
          document.querySelector("main").innerHTML =
            '<div role="alert"><h1 tabindex="-1">Setup is disabled</h1>' +
            "<p>Five wrong setup codes were entered, so this code no longer works. This protects your server from guessing. " +
            "To get a new code, run <code>pnpm admin:recover</code> where you deploy this server. " +
            "You can't turn setup back on from this page.</p>" +
            "<p>No command line? Follow \\"Recover admin access\\" in the deploy guide.</p></div>";
          document.querySelector("main h1").focus();
          document.title = "Error: Setup is disabled · Admin";
          return;
        }
        var left = out.data.attemptsLeft;
        var wrong = left === 1
          ? "That setup code didn't work. You have 1 try left. After one more wrong code, setup is disabled until you run pnpm admin:recover."
          : "That setup code didn't work. You have " + left + " tries left. Check the code in your deploy window, letter by letter.";
        setError("code", "code-error", wrong);
        showSummary([wrong]);
        codeInput.value = "";
        codeInput.focus();
        return;
      }
      if (out.status === 403 && out.data && out.data.reason === "origin") { originBlocked(); return; }
      if (out.status === 403) { stalePage(); return; }
      if (out.status === 404) {
        form.remove();
        showSummary(["Setup isn't open any more: it was finished or disabled. " +
          "If you didn't just finish it in another tab, run pnpm admin:recover where you deploy this server. " +
          "That replaces the admin passphrase and signs everyone out."]);
        var go = document.createElement("a");
        go.href = BASE + "/admin/login";
        go.textContent = "Go to sign-in";
        $("error-summary").appendChild(go);
        return;
      }
      if (out.status === 429) {
        showSummary(["Too many tries from your network. Wait a moment, then try again. This didn't use up a try."]);
        return;
      }
      unreachable();
    } catch (e) {
      unreachable();
    } finally {
      unbusy(submit);
    }
  });
}

var LOGIN_BANNERS = {
  "setup-done": "Setup is complete. Sign in with the passphrase you just chose. The setup code no longer works.",
  "signed-out": "You're signed out.",
  idle: "You were signed out after 20 minutes without activity. Sign in to continue.",
  expired: "Admin sessions last 8 hours. Sign in again to continue.",
  ended: "Your admin session ended. Sign in to continue."
};

function loginScreen() {
  var form = $("login-form");
  if (!form) return;
  wireShowToggle("show-passphrase", "passphrase");
  try {
    var reason = new URLSearchParams(window.location.search).get("reason");
    var banner = $("banner");
    if (reason && LOGIN_BANNERS[reason] && banner) banner.textContent = LOGIN_BANNERS[reason];
  } catch (e) { /* no banner without a parseable query */ }
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    showSummary(null);
    setError("passphrase", "passphrase-error", null);
    var submit = $("login-submit");
    busy(submit, "Signing in…");
    var holdDisabled = false;
    try {
      var out = await postJson("/admin/api/login", { passphrase: $("passphrase").value });
      if (out.status === 200) {
        window.location.replace(BASE + "/admin");
        return;
      }
      if (out.status === 401) {
        var msg = "That passphrase didn't work. Check it and try again.";
        setError("passphrase", "passphrase-error", msg);
        showSummary([msg]);
        return;
      }
      if (out.status === 403 && out.data && (out.data.state === "not_set_up" || out.data.state === "recovering")) {
        window.location.reload();
        return;
      }
      if (out.status === 403 && out.data && out.data.reason === "origin") { originBlocked(); return; }
      if (out.status === 403) { stalePage(); return; }
      if (out.status === 429) {
        var wait = 30;
        try {
          var ra = out.headers.get("Retry-After");
          if (ra) wait = Math.max(1, parseInt(ra, 10) || 30);
        } catch (e) { /* default wait */ }
        showSummary(["Too many tries. Wait " + wait + " seconds, then try again."]);
        var left = wait;
        holdDisabled = true;
        submit.textContent = "Sign in";
        var tick = setInterval(function () {
          left -= 1;
          if (left <= 0) {
            clearInterval(tick);
            unbusy(submit);
            showSummary(["You can try again now."]);
          }
        }, 1000);
        return;
      }
      if (out.status >= 500) { serverError(); return; }
      unreachable();
    } catch (e) {
      unreachable();
    } finally {
      if (!holdDisabled) unbusy(submit);
    }
  });
}

function endSession(reason) {
  window.location.replace(BASE + "/admin/login?reason=" + reason);
}

function diagnosticsScreen() {
  var rows = $("rows");
  if (!rows) return;
  var csrf = null;
  var idleAt = 0;
  var absoluteAt = 0;
  var warnTimer = null;
  var kickTimer = null;

  function reasonFor401() {
    var now = Date.now();
    if (absoluteAt && now >= absoluteAt) return "expired";
    if (idleAt && now >= idleAt) return "idle";
    return "ended";
  }

  async function api(path, opts) {
    var headers = {};
    if (opts && opts.csrf) headers["X-CSRF-Token"] = csrf || "";
    var res = await fetch(BASE + path, {
      method: (opts && opts.method) || "GET",
      headers: Object.assign({ "Content-Type": "application/json" }, headers),
      body: opts && opts.method === "POST" ? "{}" : undefined
    });
    if (res.status === 401) {
      endSession(reasonFor401());
      return null;
    }
    return res;
  }

  function armTimers() {
    if (warnTimer) clearTimeout(warnTimer);
    if (kickTimer) clearTimeout(kickTimer);
    var now = Date.now();
    if (absoluteAt - now <= 5 * 60 * 1000) {
      var b = $("banner");
      if (b) b.textContent = "Your admin session ends in 5 minutes and can't be extended. Save anything you need.";
    } else {
      warnTimer = setTimeout(function () {
        var bb = $("banner");
        if (bb) bb.textContent = "Your admin session ends in 5 minutes and can't be extended. Save anything you need.";
      }, Math.max(0, absoluteAt - now - 5 * 60 * 1000));
    }
    kickTimer = setTimeout(function () {
      var dialog = $("still-there");
      if (!dialog || dialog.open) return;
      var left = 60;
      var count = $("still-count");
      dialog.showModal();
      var said10 = false;
      var tick = setInterval(function () {
        left -= 1;
        if (count) count.textContent = String(left);
        if (left === 10 && !said10) { said10 = true; }
        if (left <= 0) {
          clearInterval(tick);
          dialog.close();
          doSignout(true);
        }
      }, 1000);
      dialog.dataset.tick = String(tick);
    }, Math.max(0, idleAt - now - 60 * 1000));
  }

  async function refreshTimes() {
    var res = await api("/admin/api/session");
    if (!res) return false;
    if (res.status === 403) {
      var why0 = await res.json().catch(function () { return null; });
      if (why0 && why0.reason === "origin") originBlocked(); else stalePage();
      return false;
    }
    var data = await res.json();
    csrf = data.csrfToken;
    idleAt = data.idleExpiresAt;
    absoluteAt = data.absoluteExpiresAt;
    armTimers();
    return true;
  }

  async function doSignout(silent) {
    if (!silent) {
      var res = await api("/admin/api/signout", { method: "POST", csrf: true });
      if (res && (res.status === 200 || res.status === 401)) {
        csrf = null;
        endSession("signed-out");
        return;
      }
      if (res && res.status === 403) {
        var fresh = await api("/admin/api/session");
        if (fresh && fresh.status === 200) {
          var data = await fresh.json();
          csrf = data.csrfToken;
          var retry = await api("/admin/api/signout", { method: "POST", csrf: true });
          if (retry && (retry.status === 200 || retry.status === 401)) {
            csrf = null;
            endSession("signed-out");
            return;
          }
        } else if (fresh === null) {
          return;
        }
      }
    }
    showSummary(["Sign-out didn't finish. Try again, or close this browser to end the session."]);
    var box = $("error-summary");
    if (box) {
      box.setAttribute("role", "alert");
      box.focus();
    }
  }

  function forbiddenCopy(res) {
    return res.json().then(function (data) {
      if (data && data.reason === "origin") originBlocked(); else stalePage();
    }).catch(function () { stalePage(); });
  }

  async function keepalive() {
    var res = await api("/admin/api/session/keepalive", { method: "POST", csrf: true });
    if (!res) return;
    if (res.status === 403) { await forbiddenCopy(res); return; }
    if (res.status !== 200) { serverError(); return; }
    var data = await res.json();
    idleAt = data.idleExpiresAt;
    absoluteAt = data.absoluteExpiresAt;
    if (data.csrfToken) csrf = data.csrfToken;
    var dialog = $("still-there");
    if (dialog && dialog.open) {
      var tick = Number(dialog.dataset.tick || "0");
      if (tick) clearInterval(tick);
      dialog.close();
    }
    armTimers();
  }

  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t || !t.dataset || !t.dataset.action) return;
    if (t.dataset.action === "signout") { ev.preventDefault(); doSignout(false); }
    if (t.dataset.action === "stay") { ev.preventDefault(); keepalive(); }
  });

  (async function init() {
    var ok = await refreshTimes();
    if (!ok) return;
    var diag = await api("/admin/api/diagnostics");
    if (!diag) return;
    if (diag.status === 403) { await forbiddenCopy(diag); return; }
    if (diag.status !== 200) { serverError(); return; }
    var data = await diag.json();
    var summary = $("summary");
    if (summary) {
      var n = data.summary && data.summary.needsLook ? data.summary.needsLook : 0;
      summary.textContent = n === 0 ? "All good" : n + " thing" + (n === 1 ? "" : "s") + " need a look";
    }
    (data.rows || []).forEach(function (row) {
      var dt = document.createElement("dt");
      dt.textContent = row.label;
      var dd = document.createElement("dd");
      dd.textContent = row.value;
      if (row.needsLook) dd.className = "needs-look";
      rows.appendChild(dt);
      rows.appendChild(dd);
    });
    var banner = $("banner");
    (data.banners || []).forEach(function (text) {
      var p = document.createElement("p");
      p.textContent = text;
      banner.appendChild(p);
    });
  })();
}

setupScreen();
loginScreen();
diagnosticsScreen();
})();
`;
