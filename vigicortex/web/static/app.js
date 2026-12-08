// VigiCortex portal. No inline scripts: CSP is script-src 'self'.
// Every state change sends the CSRF header (a cross-site form cannot set it).
(function () {
  "use strict";

  function call(method, url, body) {
    return fetch(url, {
      method: method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-VC-CSRF": "1" },
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 401) { location.href = "/login?next=" + encodeURIComponent(location.pathname + location.search); }
        if (!r.ok) { throw new Error(j.error || ("HTTP " + r.status)); }
        return j;
      });
    });
  }

  var toastEl, mfaPw = "";
  function show(id) { var e = document.getElementById(id); if (e) { e.classList.remove("hidden"); } }
  function hide(id) { var e = document.getElementById(id); if (e) { e.classList.add("hidden"); } }
  function showCodes(j) {
    document.getElementById("mfa-codes-list").textContent = j.recovery_codes.join("\n");
    hide("mfa-choose"); hide("mfa-totp"); hide("mfa-email"); show("mfa-codes");
  }
  function toast(msg, bad) {
    if (!toastEl) { toastEl = document.createElement("div"); toastEl.className = "toast"; document.body.appendChild(toastEl); }
    toastEl.textContent = msg;
    toastEl.className = "toast on" + (bad ? " bad" : "");
    clearTimeout(toastEl._t);
    toastEl._t = setTimeout(function () { toastEl.className = "toast"; }, bad ? 6000 : 2500);
  }
  function fail(e) { toast(e.message || String(e), true); }
  function reloadSoon(msg) { if (msg) { toast(msg); } setTimeout(function () { location.reload(); }, msg ? 500 : 0); }
  function formData(f) { var d = {}; new FormData(f).forEach(function (v, k) { d[k] = v; }); return d; }

  // ---- buttons: data-post / data-delete / data-patch / logout / copy
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("button");
    if (!b) { return; }
    var msg = b.getAttribute("data-confirm");
    var post = b.getAttribute("data-post"), del = b.getAttribute("data-delete"), patch = b.getAttribute("data-patch");
    if (post || del || patch) {
      if (msg && !window.confirm(msg)) { return; }
      var body = b.getAttribute("data-body");
      b.disabled = true;
      call(post ? "POST" : (del ? "DELETE" : "PATCH"), post || del || patch, body ? JSON.parse(body) : (del ? undefined : {}))
        .then(function () {
          var then = b.getAttribute("data-then");
          if (then) { location.href = then; } else { reloadSoon(b.getAttribute("data-done") || "Done"); }
        }).catch(function (e) { b.disabled = false; fail(e); });
    } else if (b.hasAttribute("data-mfa-start")) {
      var kind = b.getAttribute("data-mfa-start"), pw = document.getElementById("mfa-pw").value;
      if (!pw) { fail(new Error("Type your password first")); return; }
      mfaPw = pw;
      if (kind === "totp") {
        call("POST", "/api/v1/me/2fa/totp", { password: pw }).then(function (j) {
          document.getElementById("mfa-qr").src = j.qr;
          document.getElementById("mfa-secret").textContent = j.secret.replace(/(.{4})/g, "$1 ").trim();
          show("mfa-totp"); hide("mfa-email");
        }).catch(fail);
      } else { show("mfa-email"); hide("mfa-totp"); }
    } else if (b.hasAttribute("data-mfa-recovery") || b.hasAttribute("data-mfa-disable")) {
      var pw2 = document.getElementById("mfa-pw").value;
      if (!pw2) { fail(new Error("Type your password first")); return; }
      if (b.hasAttribute("data-mfa-disable")) {
        if (!window.confirm("Turn off two-factor authentication? You will be signed out.")) { return; }
        call("POST", "/api/v1/me/2fa/disable", { password: pw2 }).then(function () { location.href = "/login"; }).catch(fail);
      } else {
        call("POST", "/api/v1/me/2fa/recovery", { password: pw2 }).then(showCodes).catch(fail);
      }
    } else if (b.hasAttribute("data-reset")) {
      var row = document.querySelector('[data-reset-row="' + b.getAttribute("data-reset") + '"]');
      if (row) { row.classList.toggle("hidden"); }
    } else if (b.hasAttribute("data-logout")) {
      call("POST", "/logout").then(function () { location.href = "/login"; }).catch(fail);
    } else if (b.hasAttribute("data-copy")) {
      var src = document.getElementById(b.getAttribute("data-copy"));
      var text = src ? src.textContent : "";
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject(new Error("copy not available")))
        .then(function () { toast("Copied"); }).catch(function () {
          var r = document.createRange(); r.selectNodeContents(src);
          var s = window.getSelection(); s.removeAllRanges(); s.addRange(r); toast("Selected: press Ctrl+C");
        });
    } else if (b.hasAttribute("data-bulk")) {
      var ids = Array.prototype.map.call(document.querySelectorAll("input[data-fid]:checked"),
        function (c) { return parseInt(c.getAttribute("data-fid"), 10); });
      if (!ids.length) { return; }
      var action = b.getAttribute("data-bulk");
      var payload = { ids: ids, action: action };
      if (action === "mute") { payload.hours = 168; }
      call("POST", "/api/v1/findings-bulk", payload).then(function (j) {
        reloadSoon(j.done.length + " updated" + (j.skipped.length ? ", " + j.skipped.length + " skipped (they resolve by themselves)" : ""));
      }).catch(fail);
    }
  });

  // ---- bulk selection on the findings list
  function syncBulk() {
    var bar = document.querySelector(".bulk");
    if (!bar) { return; }
    var n = document.querySelectorAll("input[data-fid]:checked").length;
    bar.classList.toggle("on", n > 0);
    var c = bar.querySelector("[data-n]"); if (c) { c.textContent = n; }
  }
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (t.hasAttribute && t.hasAttribute("data-all")) {
      document.querySelectorAll("input[data-fid]").forEach(function (c) { c.checked = t.checked; });
    }
    if (t.matches && t.matches("input[data-fid], input[data-all]")) { syncBulk(); }
    if (t.matches && t.matches("form.filters select")) { t.form.submit(); }
  });

  // ---- forms
  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    var url = f.getAttribute("data-json-post");
    if (url) {
      ev.preventDefault();
      call("POST", url, formData(f)).then(function () { reloadSoon(f.getAttribute("data-done") || "Saved"); }).catch(fail);
      return;
    }
    if (f.hasAttribute("data-enroll")) {
      ev.preventDefault();
      var d = formData(f);
      call("POST", "/api/v1/enroll-codes", { label: d.label, ttl_minutes: parseInt(d.ttl_minutes, 10) }).then(function (j) {
        var tpl = document.getElementById("cmd-template").textContent;
        var out = document.getElementById("cmd");
        var host = String(j.label || "").split(".")[0].toLowerCase();
        var guard = host ? 'h=$(hostname -s | tr A-Z a-z); [ "$h" = "' + host + '" ] || { echo "This command is for ' +
          host + ', not $h: run it on ' + host + '."; false; } && ' : "";
        out.textContent = guard + tpl.replace(/^\s+|\s+$/g, "").split("@CODE@").join(j.code);
        document.getElementById("cmd-box").classList.remove("hidden");
        document.getElementById("cmd-expiry").textContent = new Date(j.expires_at * 1000).toLocaleString();
      }).catch(fail);
      return;
    }
    if (f.hasAttribute("data-logsrc")) {
      ev.preventDefault();
      var l = formData(f), q = function (s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; };
      var spec = l.name + ":" + l.type + ":" + l.value + (l.match ? ":" + l.match : "");
      document.getElementById("logsrc-local").textContent =
        "sudo vc-agent logs add --spec " + q(spec) + " && sudo vc-agent logs test " + q(l.name);
      document.getElementById("logsrc-hub").textContent =
        "client/vc-deploy logs " + f.getAttribute("data-host") + " --ask-pass --log " + q(spec);
      show("logsrc-out");
      return;
    }
    if (f.hasAttribute("data-mfa-email")) {
      ev.preventDefault();
      call("POST", "/api/v1/me/2fa/email", { password: mfaPw, email: formData(f).email }).then(function (j) {
        toast("Code sent to " + j.sent_to); show("mfa-email-confirm");
      }).catch(fail);
      return;
    }
    if (f.hasAttribute("data-mfa-confirm")) {
      ev.preventDefault();
      call("POST", "/api/v1/me/2fa/confirm", { kind: f.getAttribute("data-mfa-confirm"), code: formData(f).code })
        .then(showCodes).catch(fail);
      return;
    }
    if (f.hasAttribute("data-user-new")) {
      ev.preventDefault();
      var u = formData(f);
      if (u.password !== u.password2) { fail(new Error("The two passwords differ")); return; }
      call("POST", "/api/v1/users", { username: u.username, password: u.password, role: u.role })
        .then(function () { reloadSoon("Account created"); }).catch(fail);
      return;
    }
    if (f.hasAttribute("data-user-password")) {
      ev.preventDefault();
      var p = formData(f);
      if (p.password !== p.password2) { fail(new Error("The two passwords differ")); return; }
      call("POST", f.getAttribute("data-user-password"), { password: p.password })
        .then(function () { reloadSoon("Password reset; that user's sessions were closed"); }).catch(fail);
      return;
    }
    if (f.hasAttribute("data-me-password")) {
      ev.preventDefault();
      var m = formData(f);
      if (m.password !== m.password2) { fail(new Error("The two new passwords differ")); return; }
      call("POST", "/api/v1/me/password", { current: m.current, password: m.password }).then(function () {
        toast("Password changed: sign in again");
        setTimeout(function () { location.href = "/login"; }, 1200);
      }).catch(fail);
      return;
    }
    if (f.hasAttribute("data-token-new")) {
      ev.preventDefault();
      call("POST", "/api/v1/api-tokens", formData(f)).then(function (j) {
        document.getElementById("token-value").textContent = j.token;
        document.getElementById("token-box").classList.remove("hidden");
        f.reset();
      }).catch(fail);
    }
  });

  // role select on the accounts page
  document.addEventListener("change", function (ev) {
    var s = ev.target;
    if (s.matches && s.matches("select[data-role-of]")) {
      call("PATCH", "/api/v1/users/" + encodeURIComponent(s.getAttribute("data-role-of")), { role: s.value })
        .then(function () { toast("Role changed"); }).catch(function (e) { fail(e); setTimeout(function () { location.reload(); }, 1500); });
    }
  });
})();
