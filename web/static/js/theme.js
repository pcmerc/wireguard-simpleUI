// Applies the saved theme before first paint (loaded synchronously in <head>).
(function () {
  "use strict";
  var t = "auto";
  try { t = localStorage.getItem("wgsui-theme") || "auto"; } catch (e) { /* storage disabled */ }
  if (t !== "light" && t !== "dark") t = "auto";
  document.documentElement.setAttribute("data-theme", t);
})();
