/*
 * Circuit dashboard charts (circuit.php): latency, speed tests against the plan, and the outage timeline. Data comes
 * from the page as JSON (<script type="application/json" id="circuit-data">); colours from the design tokens. Every
 * chart also has a table on the page, so nothing is shown only as a picture.
 */
(function () {
  'use strict';
  var el = document.getElementById('circuit-data');
  if (!el || typeof window.Chart === 'undefined') { return; }
  var D = JSON.parse(el.textContent);
  var tok = function (n, f) { return window.opnmgrToken ? window.opnmgrToken(n, f) : f; };
  var grid = tok('color-chart-grid', 'rgba(128,128,128,0.2)');
  var axis = tok('color-chart-axis', 'gray');
  var c = [1, 2, 3, 4, 5, 6].map(function (i) { return tok('color-chart-' + i, 'gray'); });
  var fmt = function (t) {
    try {
      return new Intl.DateTimeFormat(undefined, { timeZone: D.timezone, month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }).format(new Date(t * 1000));
    } catch (e) { return new Date(t * 1000).toISOString().slice(0, 16).replace('T', ' '); }
  };
  var scales = function (yTitle) {
    return {
      x: { type: 'linear', min: D.start, max: D.end, ticks: { color: axis, maxTicksLimit: 8, callback: function (v) { return fmt(v); } }, grid: { color: grid } },
      y: { beginAtZero: true, title: { display: true, text: yTitle, color: axis }, ticks: { color: axis }, grid: { color: grid } }
    };
  };
  var tip = { callbacks: { title: function (items) { return items.length ? fmt(items[0].parsed.x) : ''; } } };
  function chart(id, cfg) {
    var cv = document.getElementById(id);
    if (cv) { new window.Chart(cv, cfg); }
  }

  chart('circuit-latency', {
    type: 'line',
    data: { datasets: [
      { label: 'Average latency (ms)', data: D.latency.map(function (p) { return { x: p.t, y: p.avg }; }), borderColor: c[0], pointRadius: 0, borderWidth: 1.5 },
      { label: 'Peak latency (ms)', data: D.latency.map(function (p) { return { x: p.t, y: p.max }; }), borderColor: c[1], pointRadius: 0, borderWidth: 1 }
    ] },
    options: { animation: false, parsing: false, scales: scales('ms'), plugins: { tooltip: tip } }
  });

  var speedSets = [
    { label: 'Download (Mbps)', data: D.speed.map(function (p) { return { x: p.t, y: p.down }; }), borderColor: c[0], backgroundColor: c[0], showLine: false, pointRadius: 3 },
    { label: 'Upload (Mbps)', data: D.speed.map(function (p) { return { x: p.t, y: p.up }; }), borderColor: c[2], backgroundColor: c[2], showLine: false, pointRadius: 3 }
  ];
  if (D.plan_down) { speedSets.push({ label: 'Plan download', data: [{ x: D.start, y: D.plan_down }, { x: D.end, y: D.plan_down }], borderColor: c[0], borderDash: [6, 4], pointRadius: 0, borderWidth: 1 }); }
  if (D.plan_up) { speedSets.push({ label: 'Plan upload', data: [{ x: D.start, y: D.plan_up }, { x: D.end, y: D.plan_up }], borderColor: c[2], borderDash: [6, 4], pointRadius: 0, borderWidth: 1 }); }
  chart('circuit-speed', { type: 'line', data: { datasets: speedSets }, options: { animation: false, parsing: false, scales: scales('Mbps'), plugins: { tooltip: tip } } });

  var classes = D.classes || {};
  var keys = Object.keys(classes);
  var tl = keys.map(function (k, i) {
    return {
      label: classes[k],
      data: D.timeline.filter(function (t) { return t.class === k; }).map(function (t) { return { x: [t.start, t.end], y: 'Circuit' }; }),
      backgroundColor: c[i % c.length], borderSkipped: false
    };
  });
  chart('circuit-timeline', {
    type: 'bar',
    data: { labels: ['Circuit'], datasets: tl },
    options: {
      animation: false, indexAxis: 'y', grouped: false,
      scales: { x: { type: 'linear', min: D.start, max: D.end, ticks: { color: axis, maxTicksLimit: 8, callback: function (v) { return fmt(v); } }, grid: { color: grid } },
                y: { stacked: true, ticks: { color: axis }, grid: { display: false } } },
      plugins: { tooltip: { callbacks: { label: function (it) { var r = it.raw.x; return it.dataset.label + ': ' + fmt(r[0]) + ' to ' + fmt(r[1]); } } } }
    }
  });
})();
