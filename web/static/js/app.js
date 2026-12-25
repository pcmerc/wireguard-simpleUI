// wireguard-simpleUI client behaviour. Progressive enhancement only: every
// action also works without JavaScript. No inline handlers (strict CSP).
(function () {
  "use strict";

  var csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

  // ---- htmx: send the CSRF token with every request ----
  document.addEventListener("htmx:configRequest", function (e) {
    e.detail.headers["X-CSRF-Token"] = csrf;
  });
  document.addEventListener("htmx:afterSwap", function (e) { enhance(e.target); });

  // ---- theme ----
  var themes = ["auto", "light", "dark"];
  function setTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("wgsui-theme", t); } catch (e) { /* ignore */ }
    document.querySelectorAll("[data-theme-select]").forEach(function (s) { s.value = t; });
  }
  function currentTheme() { return document.documentElement.getAttribute("data-theme") || "auto"; }

  document.addEventListener("click", function (e) {
    var el = e.target.closest("[data-theme-toggle]");
    if (el) {
      setTheme(themes[(themes.indexOf(currentTheme()) + 1) % themes.length]);
      return;
    }
    el = e.target.closest("[data-sidebar-toggle]");
    if (el) {
      document.getElementById("sidebar").classList.toggle("open");
      return;
    }
    if (!e.target.closest("#sidebar")) {
      var sb = document.getElementById("sidebar");
      if (sb) sb.classList.remove("open");
    }
    el = e.target.closest("[data-copy],[data-copy-target]");
    if (el) {
      var text = el.getAttribute("data-copy");
      if (text === null) {
        var t = document.querySelector(el.getAttribute("data-copy-target"));
        text = t ? (t.value !== undefined && t.tagName === "INPUT" ? t.value : t.textContent) : "";
      }
      copy(text, el);
      return;
    }
    el = e.target.closest("[data-toggle-target]");
    if (el) {
      var box = document.querySelector(el.getAttribute("data-toggle-target"));
      if (box) {
        var img = box.querySelector("img");
        if (img && !img.getAttribute("src") && box.dataset.qrSrc) {
          // The answer without an image says why there is none.
          img.addEventListener("error", function () { window.location.assign(box.dataset.qrSrc); }, { once: true });
          img.src = box.dataset.qrSrc;
        }
        box.hidden = !box.hidden;
      }
    }
  });

  document.addEventListener("change", function (e) {
    if (e.target.matches("[data-theme-select]")) setTheme(e.target.value);
    if (e.target.matches("[data-check-all]")) {
      document.querySelectorAll("[data-check]").forEach(function (c) { c.checked = e.target.checked; });
      updateBulk();
    }
    if (e.target.matches("[data-check]")) updateBulk();
    if (e.target.name === "key_mode") updateKeyMode();
  });

  function copy(text, btn) {
    var done = function () {
      var old = btn.textContent;
      btn.textContent = "✓";
      setTimeout(function () { btn.textContent = old; }, 1200);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done);
    } else {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "visually-hidden";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); done(); } catch (err) { /* ignore */ }
      ta.remove();
    }
  }

  // ---- confirmations ----
  // The days of a filter begin and end by the browser's clock. The offset
  // from UTC goes with each, as it may differ between them.
  document.addEventListener("submit", function (e) {
    e.target.querySelectorAll("[data-day-start], [data-day-end]").forEach(function (i) {
      var end = i.getAttribute("data-day-end");
      var day = e.target.elements[end || i.getAttribute("data-day-start")];
      var d = /^(\d{4})-(\d\d)-(\d\d)$/.exec(day ? day.value : "");
      i.value = d ? String(new Date(+d[1], d[2] - 1, +d[3] + (end ? 1 : 0)).getTimezoneOffset()) : "0";
    });
    // The same for the date and time of the field that is named.
    e.target.querySelectorAll("[data-tz-offset]").forEach(function (i) {
      var at = e.target.elements[i.getAttribute("data-tz-offset")];
      var d = new Date(at ? at.value : "");
      if (!isNaN(d)) i.value = String(d.getTimezoneOffset());
    });
  }, true);

  document.addEventListener("submit", function (e) {
    var form = e.target;
    var submitter = e.submitter;
    var msg = (submitter && submitter.getAttribute("data-confirm")) || null;
    if (!msg && form.hasAttribute("data-confirm")) {
      var only = form.getAttribute("data-confirm-action");
      if (!only || (submitter && submitter.value === only)) msg = form.getAttribute("data-confirm");
    }
    if (msg && !window.confirm(msg)) {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
  }, true);

  // ---- avatar fallback: replace images that fail to load (e.g. Gravatar
  // blocked) with the initials placeholder ----
  function avatarFallback(img) {
    var span = document.createElement("span");
    span.className = img.className + " avatar-" + (img.getAttribute("data-hue") || "0");
    span.textContent = img.getAttribute("data-initials") || "?";
    span.setAttribute("aria-hidden", "true");
    img.replaceWith(span);
  }
  document.addEventListener("error", function (e) {
    var img = e.target;
    if (!img || img.tagName !== "IMG" || !img.classList.contains("avatar")) return;
    avatarFallback(img);
  }, true);
  // Images that failed before this script ran.
  function sweepAvatars(root) {
    (root || document).querySelectorAll("img.avatar").forEach(function (img) {
      if (img.complete && img.naturalWidth === 0) avatarFallback(img);
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { sweepAvatars(); });
  } else {
    sweepAvatars();
  }
  document.addEventListener("htmx:afterSwap", function (e) { sweepAvatars(e.target); });

  // ---- bulk selection ----
  function updateBulk() {
    var bar = document.querySelector("[data-bulk-bar]");
    if (!bar) return;
    var n = document.querySelectorAll("[data-check]:checked").length;
    bar.hidden = n === 0;
    var c = bar.querySelector("[data-bulk-count]");
    if (c) c.textContent = n + " ✓";
  }

  // ---- key mode on the client form ----
  function updateKeyMode() {
    var sel = document.querySelector('input[name="key_mode"]:checked');
    document.querySelectorAll("[data-show-when]").forEach(function (el) {
      el.hidden = !sel || el.getAttribute("data-show-when") !== sel.value;
    });
  }

  // ---- password strength meter ----
  document.addEventListener("input", function (e) {
    if (!e.target.matches("[data-strength]")) return;
    var v = e.target.value, score = 0;
    if (v.length >= 12) score++;
    if (v.length >= 16) score++;
    if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score++;
    if (/\d/.test(v) && /[^A-Za-z0-9]/.test(v)) score++;
    var bar = document.querySelector("[data-strength-bar]");
    if (bar) bar.className = score ? "s" + score : "";
  });

  // ---- local time rendering ----
  function enhance(root) {
    root.querySelectorAll("time[data-local]").forEach(function (t) {
      var d = new Date(t.getAttribute("datetime"));
      if (!isNaN(d)) {
        t.textContent = d.toLocaleString(document.documentElement.lang || undefined, { dateStyle: "medium", timeStyle: "short" });
        t.title = d.toISOString();
      }
    });
    // datetime-local inputs are stored in UTC; show them in local time
    root.querySelectorAll('input[type="datetime-local"][data-utc]').forEach(function (inp) {
      var v = inp.getAttribute("data-utc");
      if (!v) return;
      var d = new Date(v);
      if (isNaN(d)) return;
      var pad = function (n) { return String(n).padStart(2, "0"); };
      inp.value = d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + "T" + pad(d.getHours()) + ":" + pad(d.getMinutes());
    });
    // Links rendered as a path (no base_url configured): complete them with
    // the address the browser is using, never one taken from the request.
    root.querySelectorAll("input[data-origin-link]").forEach(function (inp) {
      var v = inp.value;
      if (v.charAt(0) === "/" && v.charAt(1) !== "/") inp.value = location.origin + v;
      inp.removeAttribute("data-origin-link");
    });
    root.querySelectorAll("[data-tz-offset]").forEach(function (i) {
      i.value = String(new Date().getTimezoneOffset());
    });
    root.querySelectorAll("[data-tz-name]").forEach(function (i) {
      i.value = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    });
    root.querySelectorAll("[data-autohide]").forEach(function (a) {
      setTimeout(function () { a.classList.add("fade"); a.hidden = true; }, 6000);
    });
    updateBulk();
    updateKeyMode();
  }

  // Remove the one-shot flash parameter from the address bar.
  if (window.history && location.search.indexOf("flash=") >= 0) {
    var u = new URL(location.href);
    u.searchParams.delete("flash");
    history.replaceState(null, "", u.pathname + (u.search ? u.search : "") + u.hash);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { enhance(document); });
  } else {
    enhance(document);
  }
})();
