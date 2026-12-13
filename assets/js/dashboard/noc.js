/*
 * Wallboard (NOC) mode (3.103.0).
 *
 * Full screen without the sidebar and top bar, a clock, the last successful refresh, the connection state and a
 * critical-incident indicator, with optional rotation through saved layouts, larger text, a presentation mode that
 * hides actions and addresses, dimming (always or on a schedule) and a slow pixel shift for permanently mounted
 * screens. It is the normal dashboard page: the session, MFA, permissions and customer scope apply unchanged, it
 * stops when the session ends, and there is no public or unauthenticated URL. Settings are stored per user.
 */
(function () {
  'use strict';
  var D = window.OPNDash;
  var C = D.core, U = D.util, h = U.h;
  var html = document.documentElement;
  var N = { on: false, paused: false, rot: null, shift: null, clock: null, dimTimer: null, idx: 0 };

  function prefs() { return C.state.prefs; }
  function el(id) { return document.getElementById(id); }

  function tick() {
    var now = new Date();
    el('nocClock').textContent = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    applyDim();
  }
  function applyDim() {
    var n = prefs().noc || {};
    var dim = !!n.dim;
    if (!dim && n.dim_from && n.dim_to) {
      var now = new Date(), m = now.getHours() * 60 + now.getMinutes();
      var a = n.dim_from.split(':'), b = n.dim_to.split(':');
      var from = +a[0] * 60 + +a[1], to = +b[0] * 60 + +b[1];
      dim = from <= to ? (m >= from && m < to) : (m >= from || m < to);
    }
    html.classList.toggle('dash-dim', N.on && dim);
  }
  function rotationList() {
    var ids = (prefs().rotation && prefs().rotation.layouts) || [];
    var have = [0].concat(C.state.layouts.map(function (l) { return l.id; }));
    return ids.filter(function (i) { return have.indexOf(i) >= 0; });
  }
  function startRotation() {
    if (N.rot) { clearInterval(N.rot); N.rot = null; }
    var list = rotationList();
    el('nocPause').hidden = el('nocNext').hidden = list.length < 2;
    if (list.length < 2 || N.paused) { return; }
    N.rot = setInterval(next, ((prefs().rotation && prefs().rotation.interval) || 60) * 1000);
  }
  function next() {
    var list = rotationList();
    if (list.length < 2) { return; }
    var cur = list.indexOf(C.state.active.id || 0);
    C.loadLayout(list[(cur + 1) % list.length]);
  }
  function startShift() {
    if (N.shift) { clearInterval(N.shift); N.shift = null; }
    var dash = el('dash');
    dash.style.transform = '';
    if (!(prefs().noc || {}).shift || window.matchMedia('(prefers-reduced-motion: reduce)').matches) { return; }
    // Move the whole board by a few pixels every few minutes so static elements do not burn into the panel.
    N.shift = setInterval(function () {
      var x = Math.round(Math.random() * 8 - 4), y = Math.round(Math.random() * 6 - 3);
      dash.style.transform = 'translate(' + x + 'px,' + y + 'px)';
    }, 180000);
  }
  function enter(fromUser) {
    N.on = true;
    var n = prefs().noc || {};
    html.classList.add('dash-noc');
    html.classList.toggle('dash-large', !!n.large);
    html.classList.toggle('dash-present', !!n.presentation);
    if (n.presentation) { C.setPresentation(true); }
    el('nocLayoutName').textContent = C.state.active.name;
    tick();
    N.clock = setInterval(tick, 15000);
    startRotation();
    startShift();
    if (fromUser && document.documentElement.requestFullscreen && !document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(function () { /* the button stays available */ });
    }
    try { history.replaceState(null, '', '/dashboard.php?layout=' + (C.state.active.id || 0) + '&noc=1'); } catch (e) { /* ignore */ }
    setTimeout(function () { C.fit(); C.resizeAll(); }, 200);
    el('nocExit').focus();
  }
  function exit() {
    N.on = false;
    ['dash-noc', 'dash-large', 'dash-present', 'dash-dim'].forEach(function (c) { html.classList.remove(c); });
    [N.rot, N.shift, N.clock].forEach(function (t) { if (t) { clearInterval(t); } });
    N.rot = N.shift = N.clock = null;
    el('dash').style.transform = '';
    if (C.state.presentation) { C.setPresentation(false); }
    if (document.fullscreenElement && document.exitFullscreen) { document.exitFullscreen().catch(function () {}); }
    try { history.replaceState(null, '', '/dashboard.php?layout=' + (C.state.active.id || 0)); } catch (e) { /* ignore */ }
    setTimeout(function () { C.fit(); C.resizeAll(); }, 200);
    el('dashNoc').focus();
  }
  function settingsDialog() {
    var p = prefs(), n = p.noc || {};
    var layouts = [{ value: 0, label: 'Default (built-in)' }].concat(C.state.layouts.map(function (l) { return { value: l.id, label: l.name }; }));
    C.dialog('Wallboard settings', [
      { name: 'layouts', label: 'Rotate through these layouts', type: 'checks', options: layouts, value: (p.rotation && p.rotation.layouts) || [] },
      { name: 'interval', label: 'Show each layout for', type: 'select', value: (p.rotation && p.rotation.interval) || 60,
        options: [[15, '15 seconds'], [30, '30 seconds'], [60, '1 minute'], [120, '2 minutes'], [300, '5 minutes'], [600, '10 minutes']].map(function (o) { return { value: o[0], label: o[1] }; }) },
      { name: 'large', label: 'Larger text', type: 'checkbox', value: n.large },
      { name: 'presentation', label: 'Presentation mode: hide actions, WAN addresses and site addresses (grants no extra access)', type: 'checkbox', value: n.presentation },
      { name: 'shift', label: 'Shift the picture slightly every few minutes (protects wall-mounted screens)', type: 'checkbox', value: n.shift !== false },
      { name: 'dim', label: 'Reduce brightness', type: 'checkbox', value: n.dim },
      { name: 'dim_from', label: 'Or dim on a schedule, from (HH:MM)', value: n.dim_from || '', pattern: '([01][0-9]|2[0-3]):[0-5][0-9]', max: 5, placeholder: '20:00' },
      { name: 'dim_to', label: 'until (HH:MM)', value: n.dim_to || '', pattern: '([01][0-9]|2[0-3]):[0-5][0-9]', max: 5, placeholder: '07:00' },
      { type: 'info', text: 'The wallboard uses your normal session: it signs out when your session ends and shows only what you may see.' }
    ], 'Save', function (v) {
      var np = JSON.parse(JSON.stringify(p));
      np.rotation = { layouts: v.layouts.map(Number), interval: +v.interval };
      np.noc = { large: v.large, presentation: v.presentation, shift: v.shift, dim: v.dim, dim_from: v.dim_from, dim_to: v.dim_to };
      return C.savePrefs(np).then(function (ok) {
        if (ok && N.on) { exit(); enter(false); }
        if (ok) { C.toast('Wallboard settings saved'); }
        return ok;
      });
    });
  }

  document.addEventListener('dash:refreshed', function (e) {
    var d = e.detail, conn = el('nocConn');
    conn.replaceChildren(h('span', { class: 'dot ' + (d.ok ? 'online' : 'stale'), 'aria-hidden': 'true' }), h('span', { text: d.ok ? 'Connected' : 'Connection problem' }));
    el('nocUpdated').textContent = d.at ? 'Updated ' + d.at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) + (d.ok ? '' : ' (last good)') : '';
    var crit = el('nocCritical'), n = d.kpis ? d.kpis.critical || 0 : 0;
    crit.classList.toggle('d-none', !n);
    crit.replaceChildren(U.icon('circle-exclamation'), ' ' + n + ' critical');
  });
  document.addEventListener('dash:signedout', function () {
    el('nocConn').replaceChildren(h('span', { class: 'dot offline', 'aria-hidden': 'true' }), h('span', { text: 'Signed out' }));
    [N.rot].forEach(function (t) { if (t) { clearInterval(t); } });
  });
  document.addEventListener('dash:layout', function (e) { el('nocLayoutName').textContent = e.detail.name; });

  el('dashNoc').addEventListener('click', function () { enter(true); });
  el('nocExit').addEventListener('click', exit);
  el('nocNext').addEventListener('click', next);
  el('nocFullscreen').addEventListener('click', function () {
    if (document.fullscreenElement) { document.exitFullscreen(); } else if (document.documentElement.requestFullscreen) { document.documentElement.requestFullscreen().catch(function () {}); }
  });
  el('nocPause').addEventListener('click', function (e) {
    N.paused = !N.paused;
    e.currentTarget.setAttribute('aria-pressed', N.paused ? 'true' : 'false');
    e.currentTarget.replaceChildren(U.icon(N.paused ? 'play' : 'pause'), N.paused ? ' Resume rotation' : ' Pause rotation');
    startRotation();
  });
  document.addEventListener('keydown', function (e) { if (N.on && e.key === 'Escape' && !document.fullscreenElement && !document.querySelector('.modal.show')) { exit(); } });

  D.noc = { enter: enter, exit: exit, settings: settingsDialog };
  if (C.boot.noc) { enter(false); }
})();
