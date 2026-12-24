// Charts of a client (Chart.js): its throughput now (stats.json) and what it
// moved each day (usage.json).
(function () {
  "use strict";
  if (!window.Chart) return;

  function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
  function fmtRate(v) {
    var units = ["B/s", "KiB/s", "MiB/s", "GiB/s"], i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(v < 10 && i > 0 ? 1 : 0) + " " + units[i];
  }
  function fmtBytes(v) {
    var units = ["B", "KiB", "MiB", "GiB", "TiB"], i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (i ? v.toFixed(1) : v) + " " + units[i];
  }

  function throughput(canvas) {
    var chart = new window.Chart(canvas.getContext("2d"), {
      type: "line",
      data: {
        labels: [],
        datasets: [
          { label: canvas.dataset.labelRx, data: [], borderColor: css("--ok"), backgroundColor: "transparent", tension: 0.3, pointRadius: 0, borderWidth: 2, fill: false },
          { label: canvas.dataset.labelTx, data: [], borderColor: css("--accent"), backgroundColor: "transparent", tension: 0.3, pointRadius: 0, borderWidth: 2, fill: false }
        ]
      },
      options: {
        responsive: true, maintainAspectRatio: false, animation: false,
        interaction: { mode: "index", intersect: false },
        scales: {
          x: { ticks: { color: css("--text-3"), maxTicksLimit: 6 }, grid: { display: false } },
          y: { beginAtZero: true, suggestedMax: 1024, ticks: { color: css("--text-3"), callback: fmtRate, maxTicksLimit: 6 }, grid: { color: css("--border") } }
        },
        plugins: {
          legend: { labels: { color: css("--text-2"), boxWidth: 12 } },
          tooltip: { callbacks: { label: function (c) { return c.dataset.label + ": " + fmtRate(c.parsed.y); } } }
        }
      }
    });

    function load() {
      fetch(canvas.dataset.statsUrl, { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (r) {
          if (r.redirected) { window.location.reload(); return null; } // signed out: this does not count as use
          return r.ok ? r.json() : null;
        })
        .then(function (d) {
          if (!d) return;
          // Show seconds when the visible window is short, so ticks differ.
          var n = d.samples.length;
          var span = n > 1 ? d.samples[n - 1].t - d.samples[0].t : 0;
          var fmt = span < 15 * 60 * 1000 ? { hour: "2-digit", minute: "2-digit", second: "2-digit" } : { hour: "2-digit", minute: "2-digit" };
          chart.data.labels = d.samples.map(function (s) {
            return new Date(s.t).toLocaleTimeString([], fmt);
          });
          chart.data.datasets[0].data = d.samples.map(function (s) { return s.rx; });
          chart.data.datasets[1].data = d.samples.map(function (s) { return s.tx; });
          chart.update();
          var rx = document.querySelector('[data-stat="rx"]'), tx = document.querySelector('[data-stat="tx"]');
          if (rx && d.rx !== undefined) rx.textContent = fmtBytes(d.rx);
          if (tx && d.tx !== undefined) tx.textContent = fmtBytes(d.tx);
        })
        .catch(function () { /* transient */ });
    }
    load();
    setInterval(function () { if (document.visibilityState === "visible") load(); }, 10000);
  }

  function daily(canvas) {
    fetch(canvas.dataset.usageUrl, { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (!d) return;
        function set(label, key, color) {
          return { label: label, data: d.days.map(function (x) { return x[key]; }), backgroundColor: css(color), maxBarThickness: 18 };
        }
        new window.Chart(canvas.getContext("2d"), {
          type: "bar",
          data: {
            labels: d.days.map(function (x) {
              return new Date(x.d + "T00:00:00Z").toLocaleDateString([], { month: "short", day: "numeric", timeZone: "UTC" });
            }),
            datasets: [set(canvas.dataset.labelRx, "rx", "--ok"), set(canvas.dataset.labelTx, "tx", "--accent")]
          },
          options: {
            responsive: true, maintainAspectRatio: false, animation: false,
            interaction: { mode: "index", intersect: false },
            scales: {
              x: { stacked: true, ticks: { color: css("--text-3"), maxTicksLimit: 8 }, grid: { display: false } },
              y: { stacked: true, beginAtZero: true, suggestedMax: 1024, ticks: { color: css("--text-3"), callback: fmtBytes, maxTicksLimit: 6 }, grid: { color: css("--border") } }
            },
            plugins: {
              legend: { labels: { color: css("--text-2"), boxWidth: 12 } },
              tooltip: { callbacks: { label: function (c) { return c.dataset.label + ": " + fmtBytes(c.parsed.y); } } }
            }
          }
        });
      })
      .catch(function () { /* the page says enough without it */ });
  }

  var now = document.getElementById("traffic-chart"), days = document.getElementById("usage-chart");
  if (now) throughput(now);
  if (days) daily(days);
})();
