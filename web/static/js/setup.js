// wireguard-simpleUI device setup. The page behind a setup link makes the
// device's WireGuard key pair in the browser, sends only the public half,
// and puts the private half into the configuration that comes back. The
// private key must never be sent anywhere or stored: it lives in this page
// until it is closed. No inline handlers (strict CSP).
(function () {
  "use strict";

  var form = document.querySelector("[data-setup]");
  if (!form) return;
  var button = form.querySelector('button[type="submit"]');
  var subtle = window.isSecureContext && window.crypto && window.crypto.subtle;

  function b64uBytes(s) {
    s = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function b64(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  // makeKeys resolves to a WireGuard key pair, both halves in base64.
  function makeKeys() {
    return subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]).then(function (pair) {
      return subtle.exportKey("jwk", pair.privateKey);
    }).then(function (jwk) {
      var priv = b64uBytes(jwk.d), pub = b64uBytes(jwk.x);
      if (jwk.crv !== "X25519" || priv.length !== 32 || pub.length !== 32) throw new Error("unexpected key");
      // As "wg genkey" writes it; the public key is the same.
      priv[0] &= 248;
      priv[31] = (priv[31] & 127) | 64;
      return { priv: b64(priv), pub: b64(pub) };
    });
  }

  function showError(msg) {
    var box = form.querySelector("[data-setup-error]");
    box.textContent = msg;
    box.hidden = !msg;
  }

  // ---- the finished configurations ----
  var saved = false;
  window.addEventListener("beforeunload", function (e) {
    if (configs && !saved) { e.preventDefault(); e.returnValue = ""; }
  });
  var configs = null;

  function download(file, text) {
    // Not text/plain: some phones would add ".txt" to the name.
    var url = URL.createObjectURL(new Blob([text], { type: "application/octet-stream" }));
    var a = document.createElement("a");
    a.href = url;
    a.download = file;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
  }

  function drawQR(canvas, text) {
    var qr = qrcode(0, "M");
    qr.addData(text, "Byte");
    qr.make();
    var n = qr.getModuleCount(), quiet = 4, scale = Math.max(3, Math.floor(640 / (n + 2 * quiet)));
    canvas.width = canvas.height = (n + 2 * quiet) * scale;
    var g = canvas.getContext("2d");
    g.fillStyle = "#fff";
    g.fillRect(0, 0, canvas.width, canvas.height);
    g.fillStyle = "#000";
    for (var y = 0; y < n; y++) {
      for (var x = 0; x < n; x++) {
        if (qr.isDark(y, x)) g.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
      }
    }
  }

  function show(list) {
    var done = document.querySelector("[data-setup-done]");
    var tpl = document.querySelector("template[data-setup-config]");
    list.forEach(function (c) {
      var el = tpl.content.cloneNode(true);
      var name = el.querySelector("[data-name]");
      name.textContent = c.name;
      name.hidden = !c.name;
      var qrBox = el.querySelector("[data-qr]"), qrButton = el.querySelector("[data-show-qr]");
      var text = el.querySelector("[data-text]");
      el.querySelector("[data-save]").addEventListener("click", function () {
        saved = true;
        download(c.file, c.text);
      });
      qrButton.addEventListener("click", function () {
        saved = true;
        qrBox.hidden = !qrBox.hidden;
        if (!qrBox.hidden) drawQR(qrBox.querySelector("canvas"), c.text);
      });
      // A configuration too large for a QR code can only be saved.
      if (typeof qrcode !== "function") qrButton.hidden = true;
      el.querySelector("[data-show-text]").addEventListener("click", function () {
        saved = true;
        text.textContent = c.text;
        text.hidden = !text.hidden;
      });
      done.appendChild(el);
    });
    form.hidden = true;
    done.hidden = false;
  }

  // fill puts the private key in the place of the one placeholder.
  function fill(text, key) {
    var parts = String(text).split(form.getAttribute("data-placeholder"));
    if (parts.length !== 2) throw new Error("unexpected configuration");
    return parts.join(key);
  }

  function run() {
    var token = form.querySelector('input[name="csrf_token"]').value, keys;
    showError("");
    button.disabled = true;
    makeKeys().then(function (k) {
      keys = k;
      return fetch(form.getAttribute("action"), {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "X-CSRF-Token": token, "Accept": "application/json" },
        body: new URLSearchParams({ public_key: keys.pub })
      });
    }).then(function (res) {
      if (res.ok) return res.json();
      throw { shown: form.getAttribute(res.status === 404 || res.status === 410 ? "data-invalid" : res.status === 429 ? "data-limited" : "data-failed") };
    }).then(function (reply) {
      configs = reply.configs.map(function (c) {
        return { name: c.name, file: c.file, text: fill(c.text, keys.priv) };
      });
      show(configs);
    }).catch(function (err) {
      button.disabled = false;
      showError((err && err.shown) || form.getAttribute("data-failed"));
    });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (!button.disabled) run();
  });

  // Offered only where the browser can make such a key, tried out first:
  // the link is still unused when it cannot.
  function unsupported() { form.querySelector("[data-setup-unsupported]").hidden = false; }
  if (!subtle || !window.fetch || !window.URLSearchParams) {
    unsupported();
  } else {
    try {
      makeKeys().then(function () { button.hidden = false; }, unsupported);
    } catch (e) {
      unsupported();
    }
  }
})();
