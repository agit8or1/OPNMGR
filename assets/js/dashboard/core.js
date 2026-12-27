/*
 * Dashboard core (3.103.0): grid, layouts, editing, filters, summary cards and refresh.
 *
 *   Grid       GridStack 14 (MIT, vendored in assets/vendor). 12 columns; row height is computed so the layout fits
 *              the window (unless "Fit to window" is off); 6 columns on tablets and 1 on phones. Moving and resizing
 *              are only possible in Customize mode.
 *   Layouts    Stored per user on the server (api/dashboard_layouts.php) with a revision number: a save that lost a
 *              race with another tab is refused, never silently overwritten. The built-in layout is read-only; the
 *              first change made to it creates the user's own copy.
 *   Refresh    One request for every visible widget and the summary cards (api/dashboard_data.php). No overlapping
 *              requests, obsolete ones are aborted, polling pauses while the tab is hidden, and a failed refresh keeps
 *              the last good data on screen with a "stale" marker instead of replacing it with zeros.
 * Renderers live in widgets.js and map.js; wallboard mode in noc.js. Notes for developers: docs/DASHBOARD.md.
 */
(function () {
  'use strict';
  var D = window.OPNDash = window.OPNDash || {};
  var U = D.util, h = U.h, icon = U.icon;
  var boot = JSON.parse(document.getElementById('dashBoot').textContent);
  var REG = boot.registry;
  var root = document.getElementById('dash');
  var gridEl = document.getElementById('dashGrid');
  var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  var S = {
    active: boot.active,          // {id, name, builtin, revision, layout:{lg, sm}, settings, locked[]}
    layouts: boot.layouts,
    prefs: boot.prefs,
    editing: false, dirty: false, history: [], future: [], editStart: null,
    w: {},                        // instance id -> {item, el, body, footSlot, state, data, error, loadedAt, ro}
    lastOk: null, failedAt: null, inflight: null, timer: null, widgetTimers: {},
    filters: Object.assign({}, boot.active.settings.filters || {}),
    signedOut: false, kpis: null, presentation: false
  };
  try {
    var savedF = sessionStorage.getItem('dash-filters-' + boot.active.id);
    if (savedF) { S.filters = JSON.parse(savedF) || S.filters; }
  } catch (e) { /* storage unavailable */ }

  // --- small utilities ----------------------------------------------------------------------------------------------
  function api(url, body, signal) {
    body = Object.assign({ csrf: boot.csrf }, body || {});
    return fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }, body: JSON.stringify(body), signal: signal })
      .then(function (r) {
        if (r.status === 401) { signedOut(); throw new Error('signed out'); }
        return r.json().catch(function () { throw new Error('Bad response (' + r.status + ')'); }).then(function (j) { j._status = r.status; return j; });
      });
  }
  function toast(msg, error) {
    var t = h('div', { class: 'dash-toast' + (error ? ' error' : ''), role: error ? 'alert' : 'status', text: msg });
    document.body.appendChild(t);
    setTimeout(function () { t.remove(); }, error ? 7000 : 3500);
  }
  function live(msg) { document.getElementById('dashLive').textContent = msg; }
  function errText(j) { return (j && (j.errors || []).join(' ')) || (j && j.error) || 'Something went wrong'; }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  function settings() { return S.active.settings; }
  function signedOut() {
    if (S.signedOut) { return; }
    S.signedOut = true;
    stopTimers();
    banner('warning', 'Your session has ended. Sign in again to resume the dashboard.', [h('a', { href: '/login.php', class: 'btn btn-sm btn-primary ms-2', text: 'Sign in' })]);
    document.dispatchEvent(new CustomEvent('dash:signedout'));
  }
  function banner(tone, text, extra, id) {
    var box = document.getElementById('dashBanners');
    if (id) { var old = document.getElementById(id); if (old) { old.remove(); } }
    var b = h('div', { class: 'alert alert-' + tone + ' py-2 dash-banner d-flex align-items-center flex-wrap gap-2', role: 'alert', id: id || null }, h('span', { text: text }), extra || null,
      h('button', { type: 'button', class: 'btn-close ms-auto', 'aria-label': 'Dismiss', on: { click: function () { b.remove(); } } }));
    box.appendChild(b);
    return b;
  }

  // --- density and row height ----------------------------------------------------------------------------------------
  function density() {
    var d = settings().density || 'auto';
    if (d === 'auto') { d = window.innerHeight < 820 || window.innerWidth < 1440 ? 'compact' : 'standard'; }
    return d;
  }
  function applyDensity() {
    root.classList.remove('density-compact', 'density-standard', 'density-comfortable');
    root.classList.add('density-' + density());
  }
  function rowsOf(items) { return items.reduce(function (m, i) { return Math.max(m, i.y + i.h); }, 1); }
  function fit() {
    if (!S.grid) { return; }
    var cols = S.grid.getColumn();
    var base = { compact: 40, standard: 46, comfortable: 54 }[density()];
    var cell = base;
    if (cols === 12 && settings().autofit !== false) {
      var top = gridEl.getBoundingClientRect().top + window.scrollY;
      var main = gridEl.closest('.app-content, .app-content-full');
      var pad = main ? parseFloat(getComputedStyle(main).paddingBottom) || 0 : 16;
      var avail = window.innerHeight - top - pad - 2;
      var rows = rowsOf(currentItems());
      var min = { compact: 34, standard: 38, comfortable: 44 }[density()];
      cell = Math.max(min, Math.min(96, Math.floor(avail / rows)));
    } else if (cols === 1) {
      cell = 44;
    }
    if (cell !== S.cell) {
      S.cell = cell;
      S.grid.cellHeight(cell);
      gridEl.style.setProperty('--dash-cell', cell + 'px');
      setTimeout(resizeAll, 30);
    }
    gridEl.style.setProperty('--dash-cols', cols);
  }

  // --- layout items ----------------------------------------------------------------------------------------------------
  function currentItems() {
    // The saved desktop arrangement, with positions from the grid while it is live at 12 columns.
    var lg = S.active.layout.lg;
    if (S.grid && S.grid.getColumn() === 12) {
      S.grid.engine.nodes.forEach(function (n) {
        var it = lg.find(function (i) { return i.id === n.id; });
        if (it && S.w[n.id] && !S.w[n.id].autoShrunk) { it.x = n.x; it.y = n.y; it.w = n.w; it.h = n.h; }
      });
    }
    return lg;
  }
  function snapshot() {
    return JSON.stringify({ lg: currentItems().map(function (i) { return { id: i.id, type: i.type, x: i.x, y: i.y, w: i.w, h: i.h, config: i.config || {}, user_sized: i.user_sized || undefined }; }),
                            sm: S.active.layout.sm, settings: settings() });
  }
  function serialize() {
    var snap = JSON.parse(snapshot());
    return { layout: { lg: snap.lg, sm: snap.sm }, settings: snap.settings };
  }
  function newId(type) {
    var n = 1, id = type;
    while (S.w[id]) { n++; id = type + '-' + n; }
    return id.slice(0, 40);
  }

  // --- grid -------------------------------------------------------------------------------------------------------------
  function initGrid() {
    S.grid = GridStack.init({
      column: 12, cellHeight: 46, margin: 0, float: false, animate: !reduced, disableDrag: true, disableResize: true,
      handle: '.dw-head', resizable: { handles: 'e,se,s,sw,w' }, alwaysShowResizeHandle: false,
      columnOpts: { breakpointForWindow: true, breakpoints: [{ w: 767, c: 1 }, { w: 1099, c: 6 }], layout: 'list' },
      draggable: { cancel: '.dw-act, button, a, input, select' }
    }, gridEl);
    S.grid.on('dragstop resizestop', function (e, el) {
      if (!S.editing) { return; }
      if (e.type === 'resizestop' && el && el.gridstackNode) {
        var it = S.active.layout.lg.find(function (i) { return i.id === el.gridstackNode.id; });
        if (it) { it.user_sized = true; }
      }
      pushHistory();
    });
    S.grid.on('resizestop', function (e, el) { var id = el && el.gridstackNode && el.gridstackNode.id; if (id) { resizeOne(id); } });
    S.grid.on('change', function () { if (S.editing) { markDirty(); } fit(); });
    S.lastCols = 12;
    S.grid.on('added removed', function () { fit(); });
    window.addEventListener('resize', function () {
      var c = S.grid.getColumn();
      if (c !== S.lastCols) { S.lastCols = c; onColumns(c); }
      applyDensity();
      fit();
    });
  }
  // Phone order when the user has not arranged one: what is broken first, the map and history last.
  var PHONE_ORDER = ['attention', 'fleet', 'security', 'inventory', 'gateways', 'vpn_down', 'vpn_s2s', 'map', 'activity'];
  function onColumns(c) {
    var sm = S.active.layout.sm;
    if (c === 1) {
      var order;
      if (sm && sm.length) {
        order = sm.slice().sort(function (a, b) { return a.y - b.y; }).map(function (s) { return { id: s.id, h: s.h }; });
      } else {
        var rank = function (t) { var i = PHONE_ORDER.indexOf(t); return i < 0 ? (t === 'map' || t === 'activity' ? 90 : 50) : (i >= 7 ? 90 + i : i); };
        order = S.active.layout.lg.slice().sort(function (a, b) { return (rank(a.type) - rank(b.type)) || (a.y - b.y) || (a.x - b.x); })
          .map(function (i) { return { id: i.id, h: i.type === 'attention' ? 6 : Math.max(REG[i.type].minH, Math.min(i.h, 8)) }; });
      }
      var y = 0;
      S.grid.batchUpdate();
      order.forEach(function (o) { var w = S.w[o.id]; if (w) { S.grid.update(w.el, { x: 0, y: y, h: o.h }); y += o.h; } });
      S.grid.batchUpdate(false);
    }
    document.getElementById('dashCustomize').disabled = c === 6;
    document.getElementById('dashCustomize').title = c === 6 ? 'Widen the window (or use a phone) to customize: tablets show the desktop layout in two columns' : '';
    setTimeout(resizeAll, 60);
  }

  function widgetEl(item) {
    var def = REG[item.type];
    var locked = (S.active.locked || []).indexOf(item.id) >= 0;
    var title = (item.config && item.config.title) || def.name;
    var head = h('div', { class: 'dw-head', tabindex: '-1' });
    head.appendChild(h('span', { class: 'dw-grip', 'aria-hidden': 'true' }, icon('grip-vertical')));
    head.appendChild(h('h2', { class: 'dw-title', title: title }, icon(def.icon), h('span', { class: 'dw-title-text', text: title })));
    var badges = h('span', { class: 'd-inline-flex gap-1' });
    head.appendChild(badges);
    var headTools = h('span', { class: 'dw-headtools' });
    head.appendChild(headTools);
    var acts = h('div', { class: 'dw-actions' });
    var act = function (ico, label, fn, cls) {
      var b = h('button', { type: 'button', class: 'dw-act ' + (cls || ''), title: label, 'aria-label': label + ': ' + title }, icon(ico));
      b.addEventListener('click', function (e) { e.stopPropagation(); fn(e); });
      acts.appendChild(b);
      return b;
    };
    act('rotate', 'Refresh', function () { refreshWidget(item, true); }, 'view-only');
    act('expand', 'Full screen', function () { toggleFull(item.id); }, 'view-only');
    act('minus', 'Collapse', function (e) { toggleCollapse(item.id, e.currentTarget); }, 'view-only');
    act('sliders', 'Settings', function () { configure(item); }, 'cfg');
    act('up-right-and-down-left-from-center', 'Restore default size', function () { restoreSize(item.id); }, 'edit-only');
    if (!locked) { act('eye-slash', 'Hide', function () { removeWidget(item.id); }, 'edit-only hide-w'); }
    head.appendChild(acts);
    var body = h('div', { class: 'dw-body', id: 'dwb-' + item.id });
    var footSlot = h('div', { class: 'dw-foot-slot' });
    var dw = h('section', { class: 'dw' + (locked ? ' locked' : ''), 'aria-label': title, 'data-type': item.type }, head, body, footSlot);
    var content = h('div', { class: 'grid-stack-item-content' }, dw);
    var el = h('div', { class: 'grid-stack-item' }, content);
    head.addEventListener('keydown', function (e) { keyMove(e, item.id); });
    return { el: el, head: head, body: body, footSlot: footSlot, badges: badges, headTools: headTools, dw: dw, locked: locked };
  }

  function addWidgetToGrid(item, opts) {
    var def = REG[item.type];
    if (!def) { return null; }
    var parts = widgetEl(item);
    gridEl.appendChild(parts.el);
    S.grid.makeWidget(parts.el, { id: item.id, x: item.x, y: item.y, w: item.w, h: item.h, minW: def.minW, minH: def.minH, maxW: def.maxW, maxH: def.maxH,
                                  noMove: parts.locked, noResize: parts.locked, locked: parts.locked, autoPosition: !!(opts && opts.auto) });
    var w = S.w[item.id] = { item: item, el: parts.el, body: parts.body, footSlot: parts.footSlot, badges: parts.badges, headTools: parts.headTools, head: parts.head, dw: parts.dw, state: {}, data: null, error: null, ro: null };
    loading(w);
    if (window.ResizeObserver) {
      w.ro = new ResizeObserver(function () { resizeOne(item.id); });
      w.ro.observe(parts.body);
    }
    return w;
  }

  function destroyWidget(id) {
    var w = S.w[id];
    if (!w) { return; }
    var r = D.renderers[REG[w.item.type] ? REG[w.item.type].renderer : ''];
    if (r && r.destroy) { try { r.destroy(ctxOf(w)); } catch (e) { /* ignore */ } }
    if (w.ro) { w.ro.disconnect(); }
    if (S.widgetTimers[id]) { clearInterval(S.widgetTimers[id]); delete S.widgetTimers[id]; }
    if (w.abort) { w.abort.abort(); }
    S.grid.removeWidget(w.el, true, false);
    delete S.w[id];
  }

  function buildLayout() {
    Object.keys(S.w).forEach(destroyWidget);
    S.grid.removeAll(true);
    S.cell = null;
    S.grid.batchUpdate();
    S.active.layout.lg.forEach(function (it) { if (REG[it.type]) { it.config = it.config || {}; addWidgetToGrid(it); } });
    S.grid.batchUpdate(false);
    if (S.grid.getColumn() === 1) { onColumns(1); }
    applyDensity();
    fit();
    renderKpis();
    renderLayoutSelect();
    setupWidgetTimers();
    if (S.active.recovered) {
      banner('warning', 'This saved layout could not be used after an upgrade, so the default layout is shown. Your saved copy is unchanged; customize and save to replace it.', null, 'dash-recovered');
    }
    if (S.active.suppressed && S.active.suppressed.length) {
      banner('info', S.active.suppressed.length + ' widget(s) in this layout are not available to you and are hidden.', null, 'dash-suppressed');
    }
  }

  // --- rendering --------------------------------------------------------------------------------------------------------
  function ctxOf(w) {
    var rect = w.body.getBoundingClientRect();
    return {
      body: w.body, data: w.data, item: w.item, def: REG[w.item.type], state: w.state, dash: API, width: rect.width, height: rect.height,
      setFoot: function (node) { w.footSlot.replaceChildren(); if (node) { w.footSlot.appendChild(node); } },
      setHeadTools: function (node) { w.headTools.replaceChildren(); if (node) { w.headTools.appendChild(node); } }
    };
  }
  function loading(w) {
    w.body.replaceChildren(h('div', { class: 'dw-skel', style: { width: '70%' } }), h('div', { class: 'dw-skel', style: { width: '55%' } }), h('div', { class: 'dw-skel', style: { width: '62%' } }));
  }
  function renderWidget(id) {
    var w = S.w[id];
    if (!w) { return; }
    var def = REG[w.item.type];
    w.badges.replaceChildren();
    if (w.data && w.data.own_filter) { w.badges.appendChild(h('span', { class: 'dw-badge own', title: 'This widget uses its own filter, not the dashboard filter', text: 'Own filter' })); }
    if (w.stale && w.loadedAt) { w.badges.appendChild(h('span', { class: 'dw-badge stale', title: 'The last refresh failed; showing data from ' + w.loadedAt.toLocaleTimeString(), text: 'Stale' })); }
    if (!w.data) {
      if (w.error) { w.body.replaceChildren(U.stateEl('error', w.error, 'triangle-exclamation')); }
      return;
    }
    if (w.data.error) { w.body.replaceChildren(U.stateEl('error', w.data.error, 'triangle-exclamation')); w.footSlot.replaceChildren(); return; }
    var r = w.data.unavailable ? D.renderers.unavailable : D.renderers[def.renderer];
    if (!r) { w.body.replaceChildren(U.stateEl('error', 'No renderer for this widget', 'triangle-exclamation')); return; }
    try {
      r.render(ctxOf(w));
    } catch (e) {
      w.body.replaceChildren(U.stateEl('error', 'This widget could not be drawn', 'triangle-exclamation'));
      if (window.console) { console.warn('dashboard widget', w.item.type, e && e.stack ? e.stack : e); }
    }
  }
  function resizeOne(id) {
    var w = S.w[id];
    if (!w || !w.data || w.data.error || w.data.unavailable) { return; }
    var r = D.renderers[REG[w.item.type].renderer];
    if (r && r.resize) { try { r.resize(ctxOf(w)); } catch (e) { /* ignore */ } }
  }
  function resizeAll() { Object.keys(S.w).forEach(resizeOne); }

  // Needs attention: shrink to its rows (unless the user sized it), giving the rows to the widget below it.
  function autoHeight(item, rows) {
    var w = S.w[item.id];
    if (!w || S.editing || item.user_sized || (item.config && item.config.auto_height === false) || S.grid.getColumn() !== 12) { return; }
    var head = 40, row = { compact: 32, standard: 36, comfortable: 40 }[density()];
    // The footer ("1 item · View all incidents") shows for a single row too; leaving it out squeezed that row out of view.
    var foot = w.footSlot && w.footSlot.firstChild ? Math.max(28, w.footSlot.offsetHeight || 0) : 0;
    var shown = Math.max(1, rows);
    var content = w.body && w.body.firstChild ? w.body.firstChild.scrollHeight || 0 : 0;
    var estimate = shown * row;
    // Rows can wrap on a narrow widget: use the rendered height of the content when it is taller than the estimate.
    var want = head + Math.max(estimate, rows <= 5 ? content : 0) + foot + 8;
    var def = REG[item.type];
    var target = Math.max(def.minH, Math.min(item.h, Math.ceil(want / (S.cell || 46))));
    var node = w.el.gridstackNode;
    if (!node || node.h === target) { return; }
    var below = S.active.layout.lg.find(function (o) { return o.id !== item.id && o.y === item.y + item.h && o.x < item.x + item.w && o.x + o.w > item.x && !o.user_sized && S.w[o.id]; });
    S.grid.batchUpdate();
    S.grid.update(w.el, { h: target });
    w.autoShrunk = target !== item.h;
    if (below) {
      var bw = S.w[below.id];
      S.grid.update(bw.el, { y: item.y + target, h: below.h + (item.h - target) });
      bw.autoShrunk = target !== item.h;
    }
    S.grid.batchUpdate(false);
  }
  function restoreAutoHeights() {
    S.grid.batchUpdate();
    S.active.layout.lg.forEach(function (it) { var w = S.w[it.id]; if (w && w.autoShrunk) { S.grid.update(w.el, { x: it.x, y: it.y, w: it.w, h: it.h }); w.autoShrunk = false; } });
    S.grid.batchUpdate(false);
  }

  // --- summary cards ----------------------------------------------------------------------------------------------------
  function renderKpis() {
    var box = document.getElementById('dashKpis');
    var cfg = settings().kpis || boot.defaultSettings.kpis;
    var order = cfg.order.filter(function (k) { return boot.kpiCatalog[k] && (cfg.hidden || []).indexOf(k) < 0; });
    box.className = 'dash-kpis size-' + (cfg.size || 'standard');
    box.style.setProperty('--kpi-cols', Math.min(6, Math.max(1, order.length)));
    var cards = (S.kpis && S.kpis.cards) || {};
    box.replaceChildren();
    order.forEach(function (k, idx) {
      var c = cards[k] || { label: boot.kpiCatalog[k].label, value: '…', meta: '', tone: '' };
      var tag = U.safeHref(c.href) && !S.editing ? 'a' : 'div';
      var el = h(tag, { class: 'kpi-tile dash-kpi' + (c.tone ? ' tone-' + c.tone : '') + (S.kpis ? '' : ' is-loading'), href: tag === 'a' ? c.href : null, title: c.tip || null },
        h('div', { class: 'kpi-label', text: c.label }), h('div', { class: 'kpi-value', text: c.value }), h('div', { class: 'kpi-meta', text: c.meta || '' }));
      if (c.unavailable) { el.appendChild(h('span', { class: 'visually-hidden', text: 'Unavailable' })); }
      var edit = h('span', { class: 'dash-kpi-edit' });
      var mv = function (dir) { var o = cfg.order.slice(), i = o.indexOf(k), j = i + dir; if (j < 0 || j >= o.length) { return; } o[i] = o[j]; o[j] = k; cfg.order = o; markDirty(); renderKpis(); };
      edit.appendChild(h('button', { type: 'button', title: 'Move left', 'aria-label': 'Move ' + c.label + ' left', disabled: idx === 0 ? true : null, on: { click: function (e) { e.preventDefault(); mv(-1); } } }, icon('chevron-left')));
      edit.appendChild(h('button', { type: 'button', title: 'Move right', 'aria-label': 'Move ' + c.label + ' right', disabled: idx === order.length - 1 ? true : null, on: { click: function (e) { e.preventDefault(); mv(1); } } }, icon('chevron-right')));
      edit.appendChild(h('button', { type: 'button', title: 'Hide card', 'aria-label': 'Hide ' + c.label, on: { click: function (e) { e.preventDefault(); cfg.hidden = (cfg.hidden || []).concat([k]); markDirty(); renderKpis(); } } }, icon('xmark')));
      el.appendChild(edit);
      box.appendChild(el);
    });
    // edit bar for the cards
    var bar = document.getElementById('dashKpiBar');
    bar.replaceChildren(h('span', { class: 'text-muted', text: 'Summary cards:' }));
    var add = h('select', { class: 'form-select form-select-sm w-auto', 'aria-label': 'Add a summary card' }, h('option', { value: '', text: 'Add a card…' }));
    Object.keys(boot.kpiCatalog).forEach(function (k) {
      if (order.indexOf(k) < 0) { add.appendChild(h('option', { value: k, text: boot.kpiCatalog[k].label })); }
    });
    add.addEventListener('change', function () {
      if (!add.value) { return; }
      cfg.hidden = (cfg.hidden || []).filter(function (x) { return x !== add.value; });
      if (cfg.order.indexOf(add.value) < 0) { cfg.order.push(add.value); }
      markDirty(); renderKpis();
    });
    var size = h('select', { class: 'form-select form-select-sm w-auto', 'aria-label': 'Card size' }, h('option', { value: 'standard', text: 'Standard size' }), h('option', { value: 'compact', text: 'Compact size' }));
    size.value = cfg.size || 'standard';
    size.addEventListener('change', function () { cfg.size = size.value; markDirty(); renderKpis(); fit(); });
    bar.appendChild(add);
    bar.appendChild(size);
    bar.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-link', text: 'Restore default cards', on: { click: function () { settings().kpis = clone(boot.defaultSettings.kpis); markDirty(); renderKpis(); fit(); } } }));
    settings().kpis = cfg;
    // header: count and critical indicator (visible even when Needs attention is hidden)
    if (S.kpis) {
      document.getElementById('dashCount').textContent = S.kpis.firewalls + ' firewall' + (S.kpis.firewalls === 1 ? '' : 's') + ' in view';
      var crit = document.getElementById('dashCritical');
      var n = S.kpis.critical || 0;
      crit.classList.toggle('d-none', !n);
      crit.replaceChildren(icon('circle-exclamation'), ' ' + n + ' critical');
      if (!boot.caps.incidents) { crit.removeAttribute('href'); }
    }
  }

  // --- refresh ----------------------------------------------------------------------------------------------------------
  function requestFor(w) {
    var r = D.renderers[REG[w.item.type].renderer];
    return { id: w.item.id, type: w.item.type, config: w.item.config || {}, params: r && r.params ? r.params(w.state) : {} };
  }
  function apply(data) {
    if (data.kpis && !data.kpis.error) { S.kpis = data.kpis; renderKpis(); }
    Object.keys(data.widgets || {}).forEach(function (id) {
      var w = S.w[id];
      if (!w) { return; }
      w.data = data.widgets[id];
      w.stale = false;
      w.error = null;
      w.loadedAt = new Date();
      renderWidget(id);
    });
    if (data.filter_errors && data.filter_errors.length) {
      S.filters = data.filters || {};
      renderFilters();
      toast('Some filters were removed: ' + data.filter_errors.join(', '), true);
    }
  }
  function markStale() {
    Object.keys(S.w).forEach(function (id) { var w = S.w[id]; if (w.data) { w.stale = true; renderWidget(id); } else { w.error = 'Could not load this widget. It will retry on the next refresh.'; renderWidget(id); } });
  }
  function setUpdated(ok) {
    var up = document.getElementById('dashUpdated'), st = document.getElementById('dashStale');
    if (ok) { S.lastOk = new Date(); S.failedAt = null; }
    else { S.failedAt = new Date(); }
    up.textContent = S.lastOk ? 'updated ' + S.lastOk.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : 'not loaded yet';
    st.classList.toggle('d-none', ok);
    st.textContent = ok ? '' : 'refresh failed at ' + S.failedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + '; showing the last good data';
    document.dispatchEvent(new CustomEvent('dash:refreshed', { detail: { ok: ok, at: S.lastOk, failedAt: S.failedAt, kpis: S.kpis } }));
  }
  function refreshAll(opts) {
    if (S.signedOut) { return Promise.resolve(); }
    if (S.inflight) { S.inflight.abort(); }
    var ctl = new AbortController();
    S.inflight = ctl;
    var reqs = Object.keys(S.w).filter(function (id) { var c = S.w[id].item.config || {}; return !(opts && opts.auto) || !(+c.refresh > 0); }).map(function (id) { return requestFor(S.w[id]); });
    var btn = document.getElementById('dashRefresh');
    btn.classList.add('disabled');
    return api('/api/dashboard_data.php', { widgets: reqs, filters: S.filters, kpis: true, presentation: S.presentation }, ctl.signal)
      .then(function (j) {
        if (!j.ok) { throw new Error(j.error || 'refresh failed'); }
        apply(j);
        setUpdated(true);
      })
      .catch(function (e) {
        if (e.name === 'AbortError' || S.signedOut) { return; }
        markStale();
        setUpdated(false);
      })
      .finally(function () { if (S.inflight === ctl) { S.inflight = null; } btn.classList.remove('disabled'); });
  }
  function refreshWidget(item, announce) {
    var w = S.w[item.id];
    if (!w || S.signedOut) { return Promise.resolve(); }
    if (w.abort) { w.abort.abort(); }
    var ctl = w.abort = new AbortController();
    return api('/api/dashboard_data.php', { widgets: [requestFor(w)], filters: S.filters, kpis: false, presentation: S.presentation }, ctl.signal)
      .then(function (j) { if (!j.ok) { throw new Error(j.error); } apply(j); if (announce) { live((REG[item.type].name) + ' refreshed'); } })
      .catch(function (e) { if (e.name !== 'AbortError' && S.w[item.id]) { S.w[item.id].stale = true; renderWidget(item.id); } })
      .finally(function () { if (w.abort === ctl) { w.abort = null; } });
  }
  function stopTimers() {
    if (S.timer) { clearInterval(S.timer); S.timer = null; }
    Object.keys(S.widgetTimers).forEach(function (k) { clearInterval(S.widgetTimers[k]); });
    S.widgetTimers = {};
  }
  function every(fn, ms) {
    var skipped = false;
    var id = setInterval(function () { if (document.hidden) { skipped = true; return; } fn(); }, ms);
    document.addEventListener('visibilitychange', function () { if (!document.hidden && skipped) { skipped = false; fn(); } });
    return id;
  }
  function setupTimer() {
    if (S.timer) { clearInterval(S.timer); S.timer = null; }
    var s = +settings().refresh;
    document.getElementById('dashInterval').value = String(s);
    if (s > 0 && !S.signedOut) { S.timer = every(function () { if (!S.editing) { refreshAll({ auto: true }); } }, s * 1000); }
  }
  function setupWidgetTimers() {
    Object.keys(S.widgetTimers).forEach(function (k) { clearInterval(S.widgetTimers[k]); });
    S.widgetTimers = {};
    Object.keys(S.w).forEach(function (id) {
      var sec = +((S.w[id].item.config || {}).refresh || 0);
      if (sec > 0) { S.widgetTimers[id] = every(function () { if (S.w[id] && !S.editing) { refreshWidget(S.w[id].item); } }, sec * 1000); }
    });
  }

  // --- persistence ------------------------------------------------------------------------------------------------------
  function uniqueName(base) {
    var names = S.layouts.map(function (l) { return l.name; }), n = base, i = 2;
    while (names.indexOf(n) >= 0) { n = base + ' ' + i++; }
    return n;
  }
  function persist(message) {
    var body = serialize();
    if (S.active.builtin) {
      var name = uniqueName('My dashboard');
      return api('/api/dashboard_layouts.php', { action: 'create', name: name, layout: body.layout, settings: body.settings, make_default: true }).then(function (j) {
        if (!j.ok) { toast(errText(j), true); return false; }
        S.active.id = j.id; S.active.builtin = false; S.active.name = name; S.active.revision = 1;
        return reloadList().then(function () { toast((message ? message + '. ' : '') + 'Saved as your own layout "' + name + '", which now opens by default.'); return true; });
      });
    }
    return api('/api/dashboard_layouts.php', { action: 'save', id: S.active.id, revision: S.active.revision, layout: body.layout, settings: body.settings }).then(function (j) {
      if (j._status === 409) {
        banner('warning', 'This layout was changed in another tab or browser since you opened it.', [
          h('button', { type: 'button', class: 'btn btn-sm btn-secondary', text: 'Load the newer version', on: { click: function () { loadLayout(S.active.id); } } }),
          h('button', { type: 'button', class: 'btn btn-sm btn-primary', text: 'Save mine as a new layout', on: { click: function () { saveAs(); } } })], 'dash-conflict');
        return false;
      }
      if (!j.ok) { toast(errText(j), true); return false; }
      S.active.revision = j.revision;
      if (message) { toast(message); }
      return true;
    });
  }
  function reloadList() {
    return api('/api/dashboard_layouts.php', { action: 'list' }).then(function (j) { if (j.ok) { S.layouts = j.layouts; boot.templates = j.templates; renderLayoutSelect(); } });
  }
  function loadLayout(id) {
    return api('/api/dashboard_layouts.php', { action: 'get', id: id }).then(function (j) {
      if (!j.ok) { toast(errText(j), true); return; }
      S.active = j.layout;
      try { S.filters = JSON.parse(sessionStorage.getItem('dash-filters-' + S.active.id) || 'null') || Object.assign({}, S.active.settings.filters || {}); } catch (e) { S.filters = Object.assign({}, S.active.settings.filters || {}); }
      ['dash-conflict', 'dash-recovered', 'dash-suppressed'].forEach(function (b) { var x = document.getElementById(b); if (x) { x.remove(); } });
      buildLayout();
      renderFilters();
      setupTimer();
      try { history.replaceState(null, '', '/dashboard.php' + (S.active.id ? '?layout=' + S.active.id : '?layout=0') + (boot.noc || document.documentElement.classList.contains('dash-noc') ? '&noc=1' : '')); } catch (e) { /* ignore */ }
      document.dispatchEvent(new CustomEvent('dash:layout', { detail: { id: S.active.id, name: S.active.name } }));
      return refreshAll();
    });
  }
  function setConfig(item, patch) {
    item.config = Object.assign({}, item.config || {}, patch);
    Object.keys(item.config).forEach(function (k) { if (item.config[k] === '' || item.config[k] === null) { delete item.config[k]; } });
    var w = S.w[item.id];
    if (w) {
      var t = w.head.querySelector('.dw-title-text'); if (t) { t.textContent = item.config.title || REG[item.type].name; }
    }
    setupWidgetTimers();
    refreshWidget(item);
    if (S.editing) { markDirty(); } else { persist(); }
  }
  function saveSettings(patch, msg) {
    Object.assign(settings(), patch);
    if (S.editing) { markDirty(); return; }
    persist(msg);
  }

  // --- editing ----------------------------------------------------------------------------------------------------------
  function markDirty() {
    if (!S.editing) { return; }
    S.dirty = true;
    document.getElementById('editStatus').textContent = 'Unsaved changes';
  }
  function pushHistory() {
    var snap = snapshot();
    if (S.history[S.history.length - 1] !== snap) { S.history.push(snap); if (S.history.length > 60) { S.history.shift(); } S.future = []; }
    updateUndo();
    markDirty();
  }
  function updateUndo() {
    document.getElementById('editUndo').disabled = S.history.length < 2;
    document.getElementById('editRedo').disabled = !S.future.length;
  }
  function applySnapshot(json) {
    var snap = JSON.parse(json);
    var want = {};
    snap.lg.forEach(function (i) { want[i.id] = i; });
    S.grid.batchUpdate();
    Object.keys(S.w).forEach(function (id) { if (!want[id]) { destroyWidget(id); } });
    S.active.layout.lg = snap.lg;
    S.active.layout.sm = snap.sm;
    S.active.settings = snap.settings;
    snap.lg.forEach(function (i) {
      if (S.w[i.id]) {
        S.w[i.id].item = i;
        S.grid.update(S.w[i.id].el, { x: i.x, y: i.y, w: i.w, h: i.h });
      } else if (REG[i.type]) {
        addWidgetToGrid(i);
        refreshWidget(i);
      }
    });
    S.grid.batchUpdate(false);
    applyDensity();
    renderKpis();
    syncEditControls();
    fit();
    Object.keys(S.w).forEach(function (id) { if (S.w[id].data) { renderWidget(id); } });
  }
  function syncEditControls() {
    document.getElementById('editDensity').value = settings().density || 'auto';
    document.getElementById('editAutofit').checked = settings().autofit !== false;
  }
  function enterEdit() {
    if (S.grid.getColumn() === 6) { return; }
    restoreAutoHeights();
    S.editing = true;
    S.dirty = false;
    root.classList.add('editing');
    S.editStart = snapshot();
    S.history = [S.editStart];
    S.future = [];
    updateUndo();
    syncEditControls();
    S.grid.enableMove(true);
    S.grid.enableResize(true);
    Object.keys(S.w).forEach(function (id) { S.w[id].head.setAttribute('tabindex', '0'); if (S.w[id].dw.classList.contains('locked')) { S.grid.movable(S.w[id].el, false); S.grid.resizable(S.w[id].el, false); } });
    document.getElementById('editStatus').textContent = '';
    renderKpis();
    live('Customize mode. Drag widget headers to move them; use the corner to resize.');
    var first = Object.keys(S.w)[0];
    if (first) { S.w[first].head.focus(); }
  }
  function exitEdit() {
    S.editing = false;
    root.classList.remove('editing');
    S.grid.enableMove(false);
    S.grid.enableResize(false);
    Object.keys(S.w).forEach(function (id) { S.w[id].head.setAttribute('tabindex', '-1'); });
    renderKpis();
    Object.keys(S.w).forEach(function (id) { if (S.w[id].data) { renderWidget(id); } });
    document.getElementById('dashCustomize').focus();
  }
  function saveEdit() {
    var cols = S.grid.getColumn();
    if (cols === 1) {
      S.active.layout.sm = S.grid.engine.nodes.map(function (n) { var it = S.active.layout.lg.find(function (i) { return i.id === n.id; }); return { id: n.id, type: it.type, x: 0, y: n.y, w: 1, h: n.h, config: {} }; });
    } else {
      currentItems();
    }
    var btn = document.getElementById('editSave');
    btn.disabled = true;
    persist('Layout saved').then(function (ok) { btn.disabled = false; if (ok) { S.dirty = false; exitEdit(); } });
  }
  function cancelEdit() {
    var finish = function () { applySnapshot(S.editStart); S.dirty = false; exitEdit(); live('Changes discarded'); };
    if (!S.dirty) { finish(); return; }
    window.opnmgrConfirm({ title: 'Discard changes', message: 'Discard the changes made since you started customizing?', confirmLabel: 'Discard', destructive: true }).then(function (ok) { if (ok) { finish(); } });
  }
  function resetEdit() {
    window.opnmgrConfirm({ title: 'Reset to default', message: 'Replace this layout with the default layout? Nothing is saved until you choose Save layout.', confirmLabel: 'Reset' }).then(function (ok) {
      if (!ok) { return; }
      api('/api/dashboard_layouts.php', { action: 'get', id: 0 }).then(function (j) {
        if (!j.ok) { toast(errText(j), true); return; }
        applySnapshot(JSON.stringify({ lg: j.layout.layout.lg, sm: null, settings: j.layout.settings }));
        pushHistory();
        live('Default layout restored. Save to keep it.');
      });
    });
  }
  function undo() {
    if (S.history.length < 2) { return; }
    S.future.push(S.history.pop());
    applySnapshot(S.history[S.history.length - 1]);
    updateUndo();
    markDirty();
    live('Undone');
  }
  function redo() {
    if (!S.future.length) { return; }
    var s = S.future.pop();
    S.history.push(s);
    applySnapshot(s);
    updateUndo();
    markDirty();
    live('Redone');
  }
  function keyMove(e, id) {
    if (!S.editing) { return; }
    var w = S.w[id], n = w && w.el.gridstackNode;
    if (!n || w.dw.classList.contains('locked')) { return; }
    var cols = S.grid.getColumn(), dx = 0, dy = 0;
    if (e.key === 'ArrowLeft') { dx = -1; } else if (e.key === 'ArrowRight') { dx = 1; } else if (e.key === 'ArrowUp') { dy = -1; } else if (e.key === 'ArrowDown') { dy = 1; }
    else if (e.key === 'Delete') { e.preventDefault(); removeWidget(id); return; } else { return; }
    e.preventDefault();
    var def = REG[w.item.type];
    if (e.shiftKey) {
      var nw = Math.max(def.minW, Math.min(def.maxW, cols - n.x, n.w + dx)), nh = Math.max(def.minH, Math.min(def.maxH, n.h + dy));
      S.grid.update(w.el, { w: nw, h: nh });
      w.item.user_sized = true;
      live(def.name + ' resized to ' + nw + ' by ' + nh);
    } else {
      S.grid.update(w.el, { x: Math.max(0, Math.min(cols - n.w, n.x + dx)), y: Math.max(0, n.y + dy) });
      live(def.name + ' moved to column ' + (n.x + 1) + ', row ' + (n.y + 1));
    }
    pushHistory();
    w.head.focus();
  }
  function removeWidget(id) {
    var w = S.w[id];
    if (!w || w.dw.classList.contains('locked')) { return; }
    var name = (w.item.config && w.item.config.title) || REG[w.item.type].name;
    S.active.layout.lg = S.active.layout.lg.filter(function (i) { return i.id !== id; });
    if (S.active.layout.sm) { S.active.layout.sm = S.active.layout.sm.filter(function (i) { return i.id !== id; }); }
    destroyWidget(id);
    pushHistory();
    live(name + ' hidden. Add it again from Add widget.');
  }
  function restoreSize(id) {
    var w = S.w[id];
    if (!w) { return; }
    var def = REG[w.item.type];
    S.grid.update(w.el, { w: Math.min(def.w, S.grid.getColumn()), h: def.h });
    delete w.item.user_sized;
    pushHistory();
  }
  function addWidget(type) {
    var def = REG[type];
    if (!def) { return; }
    var id = newId(type);
    var item = { id: id, type: type, x: 0, y: rowsOf(currentItems()), w: Math.min(def.w, 12), h: def.h, config: {} };
    S.active.layout.lg.push(item);
    var w = addWidgetToGrid(item, { auto: true });
    if (w && w.el.gridstackNode) { item.x = w.el.gridstackNode.x; item.y = w.el.gridstackNode.y; }
    refreshWidget(item);
    pushHistory();
    setTimeout(function () { if (w) { w.el.scrollIntoView({ block: 'nearest', behavior: reduced ? 'auto' : 'smooth' }); w.head.focus(); } }, 50);
    live(def.name + ' added');
  }

  // --- widget actions ---------------------------------------------------------------------------------------------------
  function toggleFull(id) {
    var w = S.w[id];
    if (!w) { return; }
    var on = !w.el.classList.contains('dw-fullscreen');
    var close = function () { w.el.classList.remove('dw-fullscreen'); if (S.backdrop) { S.backdrop.remove(); S.backdrop = null; } document.removeEventListener('keydown', S.escFull); setTimeout(function () { resizeOne(id); }, 30); };
    if (!on) { close(); return; }
    S.backdrop = h('div', { class: 'dw-full-backdrop', on: { click: close } });
    document.body.appendChild(S.backdrop);
    w.el.classList.add('dw-fullscreen');
    S.escFull = function (e) { if (e.key === 'Escape') { close(); } };
    document.addEventListener('keydown', S.escFull);
    setTimeout(function () { resizeOne(id); }, 30);
  }
  function toggleCollapse(id, btn) {
    var w = S.w[id];
    var c = !w.dw.classList.contains('collapsed');
    w.dw.classList.toggle('collapsed', c);
    btn.replaceChildren(icon(c ? 'plus' : 'minus'));
    btn.setAttribute('title', c ? 'Expand' : 'Collapse');
    if (c) { w.preH = w.el.gridstackNode.h; S.grid.update(w.el, { h: 1, minH: 1 }); }
    else { S.grid.update(w.el, { h: w.preH || w.item.h, minH: REG[w.item.type].minH }); }
  }
  function acknowledge(incidentId, btn) {
    var dw = btn.closest('.dw');
    btn.disabled = true;
    api('/api/dashboard_action.php', { action: 'acknowledge', incident_id: incidentId }).then(function (j) {
      if (!j.ok) { btn.disabled = false; toast(j.error || 'Could not acknowledge', true); return; }
      live('Incident acknowledged');
      refreshAll().then(function () { keepFocus(dw); });
    }).catch(function () { btn.disabled = false; });
  }
  // The row is redrawn after an action, so the button that had focus is gone: put focus on the widget's heading
  // (focusable with tabindex -1) instead of letting it fall back to the top of the page.
  function keepFocus(dw) {
    if (document.activeElement && document.activeElement !== document.body) { return; }
    var head = dw && document.body.contains(dw) ? dw.querySelector('.dw-head') : null;
    if (head) { head.focus({ preventScroll: true }); }
  }
  // 3.148.0: Dismiss on a Needs attention row (drift only): acknowledges it, the same as on config_drift.php.
  function dismiss(kind, fid, btn) {
    if (kind !== 'drift') { return; }
    var dw = btn.closest('.dw');
    btn.disabled = true;
    api('/api/dashboard_action.php', { action: 'drift_acknowledge', firewall_id: fid }).then(function (j) {
      if (!j.ok) { btn.disabled = false; toast(j.error || 'Could not dismiss', true); return; }
      live('Drift acknowledged');
      refreshAll().then(function () { keepFocus(dw); });
    }).catch(function () { btn.disabled = false; });
  }
  function favorite(fid, on, cb) {
    api('/api/dashboard_layouts.php', { action: 'favorite', firewall_id: fid, on: on }).then(function (j) { if (j.ok) { cb(); live(on ? 'Added to favourites' : 'Removed from favourites'); } else { toast(errText(j), true); } });
  }
  function filterInventory(status) {
    var inv = Object.keys(S.w).map(function (k) { return S.w[k]; }).find(function (w) { return w.item.type === 'inventory'; });
    if (!inv) { window.location.href = '/firewalls.php?status=' + encodeURIComponent(status === 'unknown' ? 'all' : status); return; }
    inv.state.params = Object.assign(inv.state.params || {}, { status: status, page: 1 });
    refreshWidget(inv.item);
    inv.el.scrollIntoView({ block: 'nearest', behavior: reduced ? 'auto' : 'smooth' });
  }

  // --- widget settings dialog -------------------------------------------------------------------------------------------
  function configure(item) {
    var def = REG[item.type], cfg = item.config || {};
    var body = document.getElementById('configBody');
    body.replaceChildren();
    document.getElementById('configTitle').textContent = (cfg.title || def.name) + ': settings';
    var fields = {};
    Object.keys(def.options).forEach(function (k) {
      var o = def.options[k], v = cfg[k] !== undefined ? cfg[k] : o.default, fid = 'cfg-' + k, el;
      if (o.type === 'bool') {
        el = h('input', { type: 'checkbox', class: 'form-check-input', id: fid });
        el.checked = !!v;
        body.appendChild(h('div', { class: 'form-check' }, el, h('label', { class: 'form-check-label', for: fid, text: o.label })));
      } else if (o.type === 'columns') {
        var wrap = h('fieldset', null, h('legend', { class: 'form-label fs-6', text: o.label + ' (none ticked: chosen by width)' }));
        var grid = h('div', { class: 'd-flex flex-wrap gap-2' });
        el = [];
        o.values.forEach(function (c) {
          var cb = h('input', { type: 'checkbox', class: 'form-check-input', id: fid + '-' + c, value: c });
          cb.checked = (v || []).indexOf(c) >= 0;
          el.push(cb);
          grid.appendChild(h('div', { class: 'form-check' }, cb, h('label', { class: 'form-check-label', for: fid + '-' + c, text: c })));
        });
        wrap.appendChild(grid);
        body.appendChild(wrap);
      } else {
        if (o.type === 'enum') {
          el = h('select', { class: 'form-select', id: fid });
          o.values.forEach(function (x) { var op = h('option', { value: String(x), text: k === 'refresh' ? (x ? 'Every ' + (x >= 60 ? x / 60 + ' min' : x + ' s') : 'Dashboard setting') : String(x) }); if (String(v) === String(x)) { op.selected = true; } el.appendChild(op); });
        } else if (o.type === 'customer' || o.type === 'site') {
          el = h('select', { class: 'form-select', id: fid }, h('option', { value: '0', text: o.type === 'customer' ? 'Any customer' : 'Any site' }));
          (o.type === 'customer' ? boot.filterOptions.customers : boot.filterOptions.sites).forEach(function (c) { var op = h('option', { value: String(c.id), text: c.name }); if (+v === c.id) { op.selected = true; } el.appendChild(op); });
        } else if (o.type === 'int') {
          el = h('input', { type: 'number', class: 'form-control', id: fid, min: o.min, max: o.max, value: v });
        } else {
          el = h('input', { type: 'text', class: 'form-control', id: fid, maxlength: o.max || 48, value: v || '', placeholder: k === 'title' ? def.name : '' });
        }
        body.appendChild(h('div', null, h('label', { class: 'form-label', for: fid, text: o.label }), el, o.help ? h('div', { class: 'form-text', text: o.help }) : null));
      }
      fields[k] = { o: o, el: el };
    });
    var form = document.getElementById('configForm');
    form.onsubmit = function (e) {
      e.preventDefault();
      var patch = {};
      Object.keys(fields).forEach(function (k) {
        var f = fields[k], o = f.o;
        if (o.type === 'bool') { patch[k] = f.el.checked; }
        else if (o.type === 'columns') { patch[k] = f.el.filter(function (c) { return c.checked; }).map(function (c) { return c.value; }); }
        else if (o.type === 'int' || o.type === 'customer' || o.type === 'site') { patch[k] = parseInt(f.el.value, 10) || 0; }
        else if (o.type === 'enum') { patch[k] = typeof o.values[0] === 'number' ? parseInt(f.el.value, 10) : f.el.value; }
        else { patch[k] = f.el.value.trim(); }
      });
      bootstrap.Modal.getOrCreateInstance(document.getElementById('configModal')).hide();
      setConfig(item, patch);
    };
    bootstrap.Modal.getOrCreateInstance(document.getElementById('configModal')).show();
  }

  // --- catalog ----------------------------------------------------------------------------------------------------------
  function openCatalog() {
    var cat = 'all';
    var search = document.getElementById('catalogSearch');
    var cats = document.getElementById('catalogCats');
    var grid = document.getElementById('catalogGrid');
    var defaults = boot.defaultLayout.lg.map(function (i) { return i.type; });
    function draw() {
      var q = search.value.trim().toLowerCase();
      var present = currentItems().map(function (i) { return i.type; });
      grid.replaceChildren();
      Object.keys(REG).map(function (k) { return REG[k]; }).filter(function (d) {
        return (cat === 'all' || d.category === cat || (cat === 'hidden' && defaults.indexOf(d.id) >= 0 && present.indexOf(d.id) < 0))
          && (!q || (d.name + ' ' + d.description).toLowerCase().indexOf(q) >= 0);
      }).forEach(function (d) {
        var added = present.indexOf(d.id) >= 0;
        var prev = h('div', { class: 'cat-preview', 'aria-hidden': 'true' });
        for (var i = 0; i < 8; i++) { prev.appendChild(h('span', { style: { height: (20 + ((i * 37 + d.id.length * 13) % 80)) + '%' } })); }
        var btn = h('button', { type: 'button', class: 'btn btn-sm ' + (added ? 'btn-secondary' : 'btn-primary'), disabled: d.available ? null : true,
          text: !d.available ? 'Unavailable' : (added ? 'Add' : (defaults.indexOf(d.id) >= 0 ? 'Restore' : 'Add')),
          on: { click: function () { addWidget(d.id); bootstrap.Modal.getOrCreateInstance(document.getElementById('catalogModal')).hide(); } } });
        grid.appendChild(h('div', { class: 'cat-card' + (d.available ? '' : ' unavailable') }, h('h3', null, icon(d.icon), d.name), prev, h('p', { text: d.available ? d.description : d.description + ' ' + d.needs }),
          h('div', { class: 'cat-foot' }, h('span', { text: boot.categories[d.category] || d.category }), added ? h('span', { class: 'status-badge tone-success', text: 'On dashboard' }) : null, btn)));
      });
      if (!grid.children.length) { grid.appendChild(h('p', { class: 'text-muted', text: 'No widget matches.' })); }
    }
    cats.replaceChildren();
    [['all', 'All']].concat(Object.keys(boot.categories).filter(function (c) { return Object.keys(REG).some(function (k) { return REG[k].category === c; }); }).map(function (c) { return [c, boot.categories[c]]; }))
      .concat([['hidden', 'Hidden defaults']]).forEach(function (c) {
        var b = h('button', { type: 'button', class: 'btn btn-sm ' + (c[0] === cat ? 'btn-primary' : 'btn-secondary'), 'aria-pressed': c[0] === cat ? 'true' : 'false', text: c[1] });
        b.addEventListener('click', function () { cat = c[0]; cats.querySelectorAll('button').forEach(function (x) { x.className = 'btn btn-sm btn-secondary'; x.setAttribute('aria-pressed', 'false'); }); b.className = 'btn btn-sm btn-primary'; b.setAttribute('aria-pressed', 'true'); draw(); });
        cats.appendChild(b);
      });
    search.value = '';
    search.oninput = draw;
    draw();
    bootstrap.Modal.getOrCreateInstance(document.getElementById('catalogModal')).show();
    setTimeout(function () { search.focus(); }, 300);
  }

  // --- generic dialog ---------------------------------------------------------------------------------------------------
  function dialog(title, fields, okLabel, onOk) {
    document.getElementById('dashDialogTitle').textContent = title;
    document.getElementById('dashDialogOk').textContent = okLabel || 'OK';
    var body = document.getElementById('dashDialogBody');
    body.replaceChildren();
    var els = {};
    fields.forEach(function (f, i) {
      var id = 'dd-' + i;
      if (f.type === 'info') { body.appendChild(h('p', { class: 'mb-1 text-muted', text: f.text })); return; }
      if (f.type === 'checks') {
        var fs = h('fieldset', null, h('legend', { class: 'form-label fs-6', text: f.label }));
        els[f.name] = [];
        f.options.forEach(function (o, j) {
          var cb = h('input', { type: 'checkbox', class: 'form-check-input', id: id + '-' + j, value: String(o.value) });
          cb.checked = (f.value || []).map(String).indexOf(String(o.value)) >= 0;
          els[f.name].push(cb);
          fs.appendChild(h('div', { class: 'form-check' }, cb, h('label', { class: 'form-check-label', for: id + '-' + j, text: o.label })));
        });
        body.appendChild(fs);
        return;
      }
      if (f.type === 'checkbox') {
        var c = h('input', { type: 'checkbox', class: 'form-check-input', id: id });
        c.checked = !!f.value;
        els[f.name] = c;
        body.appendChild(h('div', { class: 'form-check' }, c, h('label', { class: 'form-check-label', for: id, text: f.label })));
        return;
      }
      var el;
      if (f.type === 'select') {
        el = h('select', { class: 'form-select', id: id });
        f.options.forEach(function (o) { var op = h('option', { value: String(o.value), text: o.label }); if (String(o.value) === String(f.value)) { op.selected = true; } el.appendChild(op); });
      } else {
        el = h('input', { type: f.type || 'text', class: 'form-control', id: id, value: f.value || '', maxlength: f.max || 64, required: f.required ? true : null, pattern: f.pattern || null, placeholder: f.placeholder || null });
      }
      els[f.name] = el;
      body.appendChild(h('div', null, h('label', { class: 'form-label', for: id, text: f.label }), el, f.help ? h('div', { class: 'form-text', text: f.help }) : null));
    });
    var modal = bootstrap.Modal.getOrCreateInstance(document.getElementById('dashDialog'));
    document.getElementById('dashDialogForm').onsubmit = function (e) {
      e.preventDefault();
      var vals = {};
      Object.keys(els).forEach(function (k) {
        var el = els[k];
        vals[k] = Array.isArray(el) ? el.filter(function (c) { return c.checked; }).map(function (c) { return c.value; }) : (el.type === 'checkbox' ? el.checked : el.value);
      });
      Promise.resolve(onOk(vals)).then(function (close) { if (close !== false) { modal.hide(); } });
    };
    modal.show();
    setTimeout(function () { var first = body.querySelector('input,select'); if (first) { first.focus(); } }, 300);
  }

  // --- layouts menu -----------------------------------------------------------------------------------------------------
  function renderLayoutSelect() {
    var sel = document.getElementById('dashLayoutSelect');
    sel.replaceChildren(h('option', { value: '0', text: 'Default (built-in)' }));
    S.layouts.forEach(function (l) { sel.appendChild(h('option', { value: String(l.id), text: l.name + (l.is_default ? ' ★' : '') })); });
    sel.value = String(S.active.id || 0);
    var menu = document.getElementById('dashLayoutMenu');
    menu.querySelectorAll('[data-act="rename"],[data-act="delete"]').forEach(function (b) { b.disabled = !!S.active.builtin; });
  }
  function saveAs() {
    dialog('Duplicate as a new layout', [{ name: 'name', label: 'Name', value: uniqueName(S.active.builtin ? 'My dashboard' : S.active.name + ' copy'), required: true }], 'Create', function (v) {
      var body = serialize();
      return api('/api/dashboard_layouts.php', { action: 'create', name: v.name, layout: body.layout, settings: body.settings }).then(function (j) {
        if (!j.ok) { toast(errText(j), true); return false; }
        var c = document.getElementById('dash-conflict'); if (c) { c.remove(); }
        S.dirty = false;
        if (S.editing) { exitEdit(); }
        return reloadList().then(function () { return loadLayout(j.id); }).then(function () { toast('Layout "' + v.name + '" created'); });
      });
    });
  }
  function layoutAction(act) {
    if (act === 'saveas') { saveAs(); return; }
    if (act === 'rename') {
      dialog('Rename layout', [{ name: 'name', label: 'Name', value: S.active.name, required: true }], 'Rename', function (v) {
        return api('/api/dashboard_layouts.php', { action: 'rename', id: S.active.id, name: v.name }).then(function (j) {
          if (!j.ok) { toast(errText(j), true); return false; }
          S.active.name = v.name; S.active.revision++;
          return reloadList();
        });
      });
      return;
    }
    if (act === 'default') {
      api('/api/dashboard_layouts.php', { action: 'set_default', id: S.active.id || 0 }).then(function (j) { if (j.ok) { toast('"' + S.active.name + '" now opens by default'); reloadList(); } else { toast(errText(j), true); } });
      return;
    }
    if (act === 'delete') {
      window.opnmgrConfirm({ title: 'Delete layout', message: 'Delete the layout "' + S.active.name + '"? Widgets only show data; nothing else is deleted.', confirmLabel: 'Delete', destructive: true }).then(function (ok) {
        if (!ok) { return; }
        api('/api/dashboard_layouts.php', { action: 'delete', id: S.active.id }).then(function (j) {
          if (!j.ok) { toast(errText(j), true); return; }
          reloadList().then(function () { loadLayout(0); toast('Layout deleted'); });
        });
      });
      return;
    }
    if (act === 'template') {
      if (!boot.templates.length) { toast('No shared templates have been created yet.'); return; }
      dialog('Start from a template', [
        { name: 'id', label: 'Template', type: 'select', options: boot.templates.map(function (t) { return { value: t.id, label: t.name + (t.description ? ' — ' + t.description : '') }; }) },
        { name: 'name', label: 'Name of your copy', value: uniqueName('From template'), required: true },
        { type: 'info', text: 'Your copy is yours to change. Widgets the template locks stay where they are. Later template updates never overwrite your copy.' }
      ], 'Create copy', function (v) {
        return api('/api/dashboard_layouts.php', { action: 'template_copy', id: +v.id, name: v.name }).then(function (j) {
          if (!j.ok) { toast(errText(j), true); return false; }
          return reloadList().then(function () { return loadLayout(j.id); });
        });
      });
      return;
    }
    if (act === 'noc-settings') { if (D.noc) { D.noc.settings(); } }
  }

  // --- filters ----------------------------------------------------------------------------------------------------------
  function renderFilters() {
    var box = document.getElementById('dashFilters');
    var fo = boot.filterOptions, f = S.filters;
    box.replaceChildren();
    var activeCount = Object.keys(f).filter(function (k) { return f[k] && k !== 'range'; }).length;
    var fb = document.getElementById('dashFilterBtn');
    document.getElementById('dashFilterBtnText').textContent = 'Filters' + (activeCount ? ' (' + activeCount + ')' : '');
    fb.classList.toggle('btn-primary', !!activeCount);
    fb.classList.toggle('btn-secondary', !activeCount);
    box.appendChild(h('span', { class: 'text-muted' }, icon('filter'), ' '));
    function sel(key, label, opts) {
      var s = h('select', { class: 'form-select form-select-sm' + (f[key] ? ' filter-active' : ''), 'aria-label': label }, h('option', { value: '', text: label }));
      opts.forEach(function (o) { var op = h('option', { value: String(o.id), text: o.name }); if (String(f[key] || '') === String(o.id)) { op.selected = true; } s.appendChild(op); });
      s.addEventListener('change', function () { setFilter(key, s.value ? (isNaN(+s.value) ? s.value : +s.value) : null); });
      box.appendChild(s);
    }
    if (fo.customers.length > 1) { sel('customer_id', 'All customers', fo.customers); }
    var sites = fo.sites.filter(function (s) { return !f.customer_id || s.customer_id === f.customer_id; });
    if (sites.length) { sel('site_id', 'All sites', sites); }
    if (fo.tags.length) { sel('tag_id', 'All tags', fo.tags); }
    if (fo.groups && fo.groups.length) { sel('group_id', 'All firewall groups', fo.groups); }
    if (fo.firewalls.length > 1) { sel('firewall_id', 'All firewalls', fo.firewalls); }
    sel('platform', 'All platforms', [{ id: 'opnsense', name: 'OPNsense' }, { id: 'pfsense', name: 'pfSense' }]);
    function tog(key, label, ico) {
      var b = h('button', { type: 'button', class: 'btn btn-sm ' + (f[key] ? 'btn-primary' : 'btn-secondary'), 'aria-pressed': f[key] ? 'true' : 'false' }, icon(ico), ' ' + label);
      b.addEventListener('click', function () { setFilter(key, !f[key]); });
      box.appendChild(b);
    }
    tog('favorites', 'Favourites', 'star');
    tog('problems', 'Problems only', 'triangle-exclamation');
    var range = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Time range for activity' });
    [['', 'Last 7 days'], ['24h', 'Last 24 hours'], ['30d', 'Last 30 days']].forEach(function (o) { var op = h('option', { value: o[0], text: o[1] }); if ((f.range || '') === o[0]) { op.selected = true; } range.appendChild(op); });
    range.addEventListener('change', function () { setFilter('range', range.value || null); });
    box.appendChild(range);
    if (activeCount) {
      box.appendChild(h('span', { class: 'dash-filter-count', text: activeCount + ' active' }));
      box.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-link', text: 'Clear filters', on: { click: function () { S.filters = {}; filtersChanged(); } } }));
    }
    // presets
    var pre = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Saved filters' }, h('option', { value: '', text: 'Saved filters…' }));
    (S.prefs.presets || []).forEach(function (p, i) { pre.appendChild(h('option', { value: 'p' + i, text: p.name })); });
    pre.appendChild(h('option', { value: 'save', text: '+ Save current filters…' }));
    if ((S.prefs.presets || []).length) { pre.appendChild(h('option', { value: 'manage', text: 'Delete a saved filter…' })); }
    pre.addEventListener('change', function () {
      var v = pre.value;
      pre.value = '';
      if (v.charAt(0) === 'p') { S.filters = Object.assign({}, S.prefs.presets[+v.slice(1)].filters); filtersChanged(); }
      else if (v === 'save') {
        dialog('Save filters', [{ name: 'name', label: 'Name', required: true }], 'Save', function (vals) {
          var prefs = clone(S.prefs);
          prefs.presets = (prefs.presets || []).filter(function (p) { return p.name !== vals.name; }).concat([{ name: vals.name, filters: S.filters }]);
          return savePrefs(prefs).then(function (ok) { if (ok) { renderFilters(); toast('Filters saved'); } return ok; });
        });
      } else if (v === 'manage') {
        dialog('Delete saved filters', [{ name: 'del', label: 'Delete', type: 'checks', options: S.prefs.presets.map(function (p) { return { value: p.name, label: p.name }; }) }], 'Delete', function (vals) {
          var prefs = clone(S.prefs);
          prefs.presets = prefs.presets.filter(function (p) { return vals.del.indexOf(p.name) < 0; });
          return savePrefs(prefs).then(function (ok) { if (ok) { renderFilters(); } return ok; });
        });
      }
    });
    box.appendChild(pre);
  }
  function setFilter(k, v) {
    if (v === null || v === false || v === '') { delete S.filters[k]; } else { S.filters[k] = v; }
    if (k === 'customer_id') { delete S.filters.site_id; }
    filtersChanged();
  }
  function filtersChanged() {
    try { sessionStorage.setItem('dash-filters-' + S.active.id, JSON.stringify(S.filters)); } catch (e) { /* ignore */ }
    settings().filters = clone(S.filters);
    if (S.editing) { markDirty(); }
    Object.keys(S.w).forEach(function (id) { if (S.w[id].state.params) { S.w[id].state.params.page = 1; } });
    renderFilters();
    refreshAll();
  }
  function savePrefs(prefs) {
    return api('/api/dashboard_layouts.php', { action: 'prefs_save', prefs: prefs }).then(function (j) {
      if (!j.ok) { toast(errText(j), true); return false; }
      S.prefs = j.prefs;
      return true;
    });
  }

  // --- public API for renderers and wallboard mode ------------------------------------------------------------------------
  var API = D.core = {
    boot: boot, state: S, api: api, toast: toast, live: live, dialog: dialog, settings: settings,
    refreshAll: refreshAll, refreshWidget: refreshWidget, setConfig: setConfig, saveSettings: saveSettings, configure: configure,
    autoHeight: autoHeight, acknowledge: acknowledge, dismiss: dismiss, favorite: favorite, filterInventory: filterInventory, loadLayout: loadLayout,
    savePrefs: savePrefs, fit: fit, resizeAll: resizeAll, stopTimers: stopTimers, setupTimer: setupTimer,
    setPresentation: function (on) { S.presentation = !!on; refreshAll(); }
  };

  // --- start ------------------------------------------------------------------------------------------------------------
  function start() {
    initGrid();
    buildLayout();
    renderFilters();
    if (boot.initial && Object.keys(S.filters).join() === Object.keys(boot.active.settings.filters || {}).join() && JSON.stringify(S.filters) === JSON.stringify(boot.active.settings.filters || {})) {
      apply(boot.initial);
      setUpdated(true);
    } else {
      refreshAll();
    }
    setupTimer();
    document.getElementById('dashRefresh').addEventListener('click', function () { refreshAll(); });
    document.getElementById('dashFilterBtn').addEventListener('click', function (e) {
      var box = document.getElementById('dashFilters'), open = !box.classList.contains('open');
      box.classList.toggle('open', open);
      e.currentTarget.setAttribute('aria-expanded', open ? 'true' : 'false');
      S.cell = null;
      fit();
      if (open) { var f = box.querySelector('select,button'); if (f) { f.focus(); } }
    });
    document.getElementById('dashInterval').addEventListener('change', function (e) { settings().refresh = +e.target.value; setupTimer(); if (!S.active.builtin && !S.editing) { persist(); } else if (S.editing) { markDirty(); } });
    document.getElementById('dashCustomize').addEventListener('click', function () { if (S.editing) { saveEdit(); } else { enterEdit(); } });
    document.getElementById('editSave').addEventListener('click', saveEdit);
    document.getElementById('editCancel').addEventListener('click', cancelEdit);
    document.getElementById('editReset').addEventListener('click', resetEdit);
    document.getElementById('editUndo').addEventListener('click', undo);
    document.getElementById('editRedo').addEventListener('click', redo);
    document.getElementById('editAdd').addEventListener('click', openCatalog);
    document.getElementById('editCompact').addEventListener('click', function () { S.grid.compact(); pushHistory(); });
    document.getElementById('editDensity').addEventListener('change', function (e) { settings().density = e.target.value; applyDensity(); fit(); markDirty(); });
    document.getElementById('editAutofit').addEventListener('change', function (e) { settings().autofit = e.target.checked; S.cell = null; fit(); markDirty(); });
    document.getElementById('dashLayoutSelect').addEventListener('change', function (e) {
      var go = function () { if (S.editing) { S.dirty = false; exitEdit(); } loadLayout(+e.target.value); };
      if (S.editing && S.dirty) {
        window.opnmgrConfirm({ title: 'Discard changes', message: 'Switch layouts and discard your unsaved changes?', confirmLabel: 'Discard', destructive: true }).then(function (ok) { if (ok) { go(); } else { e.target.value = String(S.active.id || 0); } });
      } else { go(); }
    });
    document.getElementById('dashLayoutMenu').addEventListener('click', function (e) { var b = e.target.closest('[data-act]'); if (b) { layoutAction(b.getAttribute('data-act')); } });
    document.addEventListener('keydown', function (e) {
      if (!S.editing) { return; }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') { e.preventDefault(); if (e.shiftKey) { redo(); } else { undo(); } }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'y') { e.preventDefault(); redo(); }
    });
    window.addEventListener('beforeunload', function (e) { if (S.editing && S.dirty) { e.preventDefault(); e.returnValue = ''; } });
    document.addEventListener('themechange', function () { Object.keys(S.w).forEach(function (id) { if (S.w[id].item.type === 'fleet' && S.w[id].data) { renderWidget(id); } }); });
    setTimeout(fit, 50);
    document.dispatchEvent(new CustomEvent('dash:ready'));
  }
  start();
})();
