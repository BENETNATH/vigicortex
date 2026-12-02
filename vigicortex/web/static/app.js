// No inline scripts: CSP is script-src 'self'. Every state change sends the CSRF header.
(function () {
  "use strict";
  function call(method, url, body) {
    return fetch(url, {
      method: method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-VC-CSRF": "1" },
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) { throw new Error(j.error || ("HTTP " + r.status)); }
        return j;
      });
    });
  }
  function fail(e) { window.alert(e.message || String(e)); }

  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("button");
    if (!b) { return; }
    var post = b.getAttribute("data-post"), del = b.getAttribute("data-delete");
    if (post) {
      var body = b.getAttribute("data-body");
      call("POST", post, body ? JSON.parse(body) : {}).then(function () { location.reload(); }).catch(fail);
    } else if (del) {
      var msg = b.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) { return; }
      call("DELETE", del).then(function () {
        var then = b.getAttribute("data-then");
        if (then) { location.href = then; } else { location.reload(); }
      }).catch(fail);
    }
  });

  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    var url = f.getAttribute("data-json-post");
    if (url) {
      ev.preventDefault();
      var data = {};
      new FormData(f).forEach(function (v, k) { data[k] = v; });
      call("POST", url, data).then(function () { location.reload(); }).catch(fail);
    } else if (f.hasAttribute("data-code-form")) {
      ev.preventDefault();
      var d = {};
      new FormData(f).forEach(function (v, k) { d[k] = v; });
      d.ttl_minutes = parseInt(d.ttl_minutes, 10);
      call("POST", "/api/v1/enroll-codes", d).then(function (j) {
        var out = document.getElementById("code-out");
        out.hidden = false;
        out.textContent = "Code: " + j.code + "\nValid until: " + new Date(j.expires_at * 1000).toLocaleString() +
          "\n(shown once; store nothing, it works a single time)";
      }).catch(fail);
    }
  });
})();
