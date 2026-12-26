// wireguard-simpleUI passkeys (WebAuthn). A form with data-passkey="create"
// or "get" runs a ceremony when submitted: it asks data-begin (with the
// CSRF header) for the options, lets the browser and the authenticator
// answer, and posts the answer in the form's "credential" field. The forms
// stay hidden where the browser has no WebAuthn. No inline handlers
// (strict CSP).
(function () {
  "use strict";

  var supported = !!(window.PublicKeyCredential && navigator.credentials &&
    navigator.credentials.create && navigator.credentials.get && window.fetch);

  // ---- base64url, for browsers without the JSON helpers ----
  function fromB64u(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function toB64u(buf) {
    if (!buf) return null;
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function decodeList(list) {
    return (list || []).map(function (c) {
      var d = { type: c.type, id: fromB64u(c.id) };
      if (c.transports) d.transports = c.transports;
      return d;
    });
  }

  function creationOptions(o) {
    if (PublicKeyCredential.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(o);
    var p = Object.assign({}, o);
    p.challenge = fromB64u(o.challenge);
    p.user = Object.assign({}, o.user, { id: fromB64u(o.user.id) });
    if (o.excludeCredentials) p.excludeCredentials = decodeList(o.excludeCredentials);
    return p;
  }
  function requestOptions(o) {
    if (PublicKeyCredential.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(o);
    var p = Object.assign({}, o);
    p.challenge = fromB64u(o.challenge);
    if (o.allowCredentials) p.allowCredentials = decodeList(o.allowCredentials);
    return p;
  }

  function credentialJSON(cred) {
    if (typeof cred.toJSON === "function") {
      try { return cred.toJSON(); } catch (e) { /* fall back below */ }
    }
    var r = cred.response, resp = { clientDataJSON: toB64u(r.clientDataJSON) };
    if (r.attestationObject) {
      resp.attestationObject = toB64u(r.attestationObject);
      if (r.getTransports) resp.transports = r.getTransports();
    } else {
      resp.authenticatorData = toB64u(r.authenticatorData);
      resp.signature = toB64u(r.signature);
      if (r.userHandle) resp.userHandle = toB64u(r.userHandle);
    }
    return {
      id: cred.id, rawId: toB64u(cred.rawId), type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: resp,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
    };
  }

  function showError(form, msg) {
    var box = form.querySelector("[data-passkey-error]");
    if (!box) return;
    box.textContent = msg;
    box.hidden = !msg;
  }

  function run(form) {
    var kind = form.getAttribute("data-passkey");
    var token = (form.querySelector('input[name="csrf_token"]') || {}).value || "";
    var buttons = form.querySelectorAll("button");
    var busy = function (on) { buttons.forEach(function (b) { b.disabled = on; }); };
    showError(form, "");
    busy(true);
    fetch(form.getAttribute("data-begin"), {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { "X-CSRF-Token": token, "Accept": "application/json" }
    }).then(function (res) {
      // Without a session (any more) the answer is the page to go to first.
      if (res.redirected) {
        var to = new URL(res.url);
        return { redirect: to.pathname + to.search };
      }
      return res.json().catch(function () { return {}; });
    }).then(function (reply) {
      if (reply.redirect && reply.redirect.charAt(0) === "/" && reply.redirect.charAt(1) !== "/") {
        window.location.assign(reply.redirect);
        return null;
      }
      if (!reply.options || !reply.options.publicKey) {
        throw { shown: reply.error || form.getAttribute("data-failed") };
      }
      var pk = reply.options.publicKey;
      return kind === "create"
        ? navigator.credentials.create({ publicKey: creationOptions(pk) })
        : navigator.credentials.get({ publicKey: requestOptions(pk) });
    }).then(function (cred) {
      if (cred === null) return;
      if (!cred) throw {};
      form.querySelector('input[name="credential"]').value = JSON.stringify(credentialJSON(cred));
      // A native submission: the server answers with a page.
      HTMLFormElement.prototype.submit.call(form);
    }).catch(function (err) {
      busy(false);
      var msg = err && err.shown;
      if (!msg && err && (err.name === "NotAllowedError" || err.name === "AbortError")) msg = form.getAttribute("data-cancelled");
      showError(form, msg || form.getAttribute("data-failed"));
      if (buttons.length) buttons[0].focus(); // it lost it while it was off
    });
  }

  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!form.hasAttribute || !form.hasAttribute("data-passkey")) return;
    e.preventDefault();
    if (supported) run(form);
  });

  function init() {
    if (!supported) return;
    document.querySelectorAll("[data-passkey], [data-passkey-only]").forEach(function (el) { el.hidden = false; });
    document.querySelectorAll("[data-passkey-unsupported]").forEach(function (el) { el.hidden = true; });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
