/*
 * Locations map widget (3.103.0; tile handling for OpenStreetMap's usage policy, 3.103.2).
 *
 * Tiles:
 *   - The map is created once per widget and gets its real view (saved view, or fitted to the firewalls) before a tile
 *     layer exists, so no tiles are fetched for a temporary world view. The layer is added only once the widget has a
 *     size (not while collapsed or hidden), is reused across data refreshes (which only replace markers), loads only
 *     when panning or zooming stops (updateWhenIdle), and never prefetches beyond Leaflet's small edge buffer.
 *   - OpenStreetMap: https://tile.openstreetmap.org/{z}/{x}/{y}.png, referrerPolicy strict-origin-when-cross-origin (the
 *     browser sends this installation's origin only: no path, no query string), static attribution linking to
 *     https://www.openstreetmap.org/copyright. Other providers keep referrerPolicy no-referrer and plain-text attribution.
 *   - Failures: tile errors, a Content-Security-Policy block, or (OpenStreetMap) an "Access blocked" image, which arrives
 *     as a normal HTTP 200 PNG and so cannot be recognised from the image. For that, after the first tile loads, the
 *     browser re-reads that one tile (normally from its own cache) and checks the Cache-Control header the server
 *     sent: real tiles carry max-age, block images no-cache. Once failed, tiles stop, a themed notice offers Retry, a
 *     list of firewall locations and (administrators) the provider settings; nothing retries by itself.
 * Markers, clustering, popups (DOM, never HTML from data), themes, full screen and the remembered view are unchanged.
 */
(function () {
  'use strict';
  var D = window.OPNDash = window.OPNDash || {};
  var R = D.renderers = D.renderers || {};
  var U = D.util;
  var TONES = [['healthy', 'Healthy', '✓'], ['warning', 'Warning', '!'], ['degraded', 'Degraded', '!'], ['critical', 'Offline or critical', '✕'], ['unknown', 'Stale or unknown', '?']];
  var RANK = { critical: 4, degraded: 3, warning: 2, unknown: 1, healthy: 0 };
  var GLYPH = { healthy: '', warning: '!', degraded: '!', critical: '✕', unknown: '?' };
  var STATUS = { online: 'Online', stale: 'Stale', offline: 'Offline', unknown: 'Never seen' };
  // Trusted static markup (not from data): OpenStreetMap's required attribution with the copyright link.
  var OSM_ATTRIBUTION = '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> contributors';
  var FAIL_ERRORS = 4;          // tile errors with nothing loaded, or
  var FAIL_ERRORS_MIXED = 12;   // errors in total even if some tiles loaded
  var REASONS = {
    blocked: 'The provider answered with "access blocked" images instead of map tiles.',
    csp: 'The browser\'s security policy did not allow the tile server.',
    error: 'Tiles could not be loaded (network problem or provider outage).'
  };

  function themeOf(cfg) {
    var t = (cfg && cfg.map_theme) || 'auto';
    if (t === 'auto') { t = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light'; }
    return t;
  }
  function escapeText(s) {
    return String(s || '').replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }
  function popup(p) {
    var h = U.h;
    var dl = h('dl');
    [['Customer', p.customer || '—'], ['Site', p.site || '—'], ['Platform', p.platform], ['Status', STATUS[p.status] || p.status], ['Health', p.health + '%'],
     ['Last check-in', p.seen ? U.ago(p.seen) : 'Never'], ['Open incidents', String(p.alerts)]].forEach(function (kv) {
      dl.appendChild(h('dt', { text: kv[0] }));
      dl.appendChild(h('dd', { text: kv[1] }));
    });
    return h('div', { class: 'map-pop' }, h('strong', { text: p.name }), p.place ? h('div', { class: 'text-muted', text: p.place }) : null, dl,
      U.link('View firewall', '/firewall_details.php?id=' + encodeURIComponent(p.id)));
  }
  function report(ctx, state) {
    var st = ctx.state;
    if (st.reported === state) { return; }
    st.reported = state;
    ctx.dash.api('/api/dashboard_action.php', { action: 'map_status', state: state }).catch(function () { /* best effort */ });
  }

  /** Firewall locations as a table: the same information as the markers, for when there is no map. */
  function locationsList(ctx) {
    var h = U.h, d = ctx.data;
    var rows = d.points.slice().sort(function (a, b) { return (RANK[b.tone] - RANK[a.tone]) || a.name.localeCompare(b.name); });
    var t = h('table', { class: 'dt' });
    t.appendChild(h('thead', null, h('tr', null, h('th', { scope: 'col', text: 'Firewall' }), h('th', { scope: 'col', text: 'Customer / site' }),
      h('th', { scope: 'col', text: 'State' }), h('th', { scope: 'col', class: 'end', text: 'Health' }), h('th', { scope: 'col', text: 'Place' }))));
    var tb = h('tbody');
    rows.forEach(function (p) {
      tb.appendChild(h('tr', null,
        h('td', null, U.link(p.name, '/firewall_details.php?id=' + encodeURIComponent(p.id), 'fw-name')),
        h('td', { text: [p.customer, p.site].filter(Boolean).join(' / ') || '—' }),
        h('td', null, h('span', { class: 'd-inline-flex align-items-center gap-1' }, h('span', { class: 'dot ' + p.tone, 'aria-hidden': 'true' }), (STATUS[p.status] || p.status) + (p.alerts ? ', ' + p.alerts + ' incident(s)' : ''))),
        h('td', { class: 'end num', text: p.health + '%' }),
        h('td', { class: 'text-muted', text: p.place || (p.lat.toFixed(2) + ', ' + p.lng.toFixed(2)) })));
    });
    t.appendChild(tb);
    var wrap = h('div', { class: 'map-list' }, rows.length ? t : U.stateEl('', 'No firewall has a location yet.', 'location-dot'));
    if (d.unlocated) { wrap.appendChild(h('div', { class: 'small text-muted px-3 py-2', text: d.unlocated + ' firewall(s) without a location are not listed.' })); }
    return wrap;
  }

  R.map = {
    render: function (ctx) {
      var st = ctx.state, d = ctx.data, cfg = ctx.item.config || {}, h = U.h;
      if (!window.L) { ctx.body.replaceChildren(U.stateEl('error', 'The map library did not load.', 'triangle-exclamation')); return; }
      // Background map switched off by an administrator: the list is the widget.
      if (d.tiles.mode === 'disabled') {
        this.destroy(ctx);
        ctx.body.replaceChildren(h('div', { class: 'map-list-only' }, h('div', { class: 'small text-muted px-3 pt-2', text: 'The background map is turned off; firewall locations are listed instead.' }), locationsList(ctx)));
        ctx.setFoot(d.settings_href ? h('div', { class: 'dw-foot' }, h('span'), U.link('Map provider settings', d.settings_href)) : null);
        return;
      }
      if (!st.map || !ctx.body.contains(st.el)) { this.build(ctx); }
      st.el.classList.toggle('map-dark', themeOf(cfg) === 'dark');
      st.el.classList.toggle('map-light', themeOf(cfg) !== 'dark');
      this.markers(ctx);
      if (!st.fitted) {
        // The real view first, so the first tiles requested are the ones the user will see.
        var saved = ctx.dash.settings().map;
        if (saved && saved.center && saved.zoom) { st.map.setView(saved.center, saved.zoom, { animate: false }); } else { this.fit(ctx, true); }
        st.fitted = true;
      }
      // A provider change (settings) replaces the layer; a data refresh does not touch it.
      if (st.tiles && st.tileKey !== d.tiles.mode + '|' + d.tiles.url) { this.removeTiles(ctx); }
      this.ensureTiles(ctx);
      this.showList(ctx, st.listMode);
    },

    markers: function (ctx) {
      var st = ctx.state, d = ctx.data, cfg = ctx.item.config || {};
      st.layer.clearLayers();
      st.plain.clearLayers();
      if (st.server) { st.map.removeLayer(st.server); st.server = null; }
      var target = cfg.cluster !== false ? st.layer : st.plain;
      d.points.forEach(function (p) {
        var m = L.marker([p.lat, p.lng], { icon: L.divIcon({ className: '', html: '', iconSize: [16, 16], iconAnchor: [8, 8] }), title: p.name + ' (' + p.tone + ')', alt: p.name, keyboard: true, tone: p.tone });
        m.on('add', function () {
          var el = m.getElement();
          if (el) { var dot = document.createElement('div'); dot.className = 'mk ' + p.tone; dot.textContent = GLYPH[p.tone]; el.replaceChildren(dot); }
        });
        m.bindPopup(function () { return popup(p); });
        target.addLayer(m);
      });
      if (d.server) {
        st.server = L.marker([d.server.lat, d.server.lng], { icon: L.divIcon({ className: '', html: '', iconSize: [18, 18], iconAnchor: [9, 9] }), title: 'Management server', zIndexOffset: 1000 });
        st.server.on('add', function () { var el = st.server.getElement(); if (el) { var b = document.createElement('div'); b.className = 'mk server'; el.replaceChildren(b); } });
        st.server.bindPopup(function () {
          return U.h('div', { class: 'map-pop' }, U.h('strong', { text: 'Management server' }), U.h('div', { text: d.server.label }),
            d.can_set_server ? U.link('Change its location', '/settings.php#server_location') : null);
        });
        st.server.addTo(st.map);
      }
      st.note.replaceChildren();
      if (d.unlocated) { st.note.appendChild(document.createTextNode(d.unlocated + ' without a location')); }
      if (!d.server && d.can_set_server && (cfg.show_server !== false)) {
        if (d.unlocated) { st.note.appendChild(document.createTextNode(' · ')); }
        st.note.appendChild(U.link('Set the management server location', '/settings.php#server_location'));
      }
      st.note.hidden = !st.note.childNodes.length;
      st.serverBtn.hidden = !d.server;
      // Firewalls without coordinates: once per page, ask the location endpoint to fill them in (a few cached GeoIP
      // lookups per call, as before 3.103.0), then refresh the data (markers only).
      if (d.unlocated && !st.locateAsked) {
        st.locateAsked = true;
        fetch('/api/get_map_locations.php', { credentials: 'same-origin' }).then(function (r) { return r.ok ? r.json() : null; })
          .then(function (j) { if (j && j.success) { ctx.dash.refreshWidget(ctx.item); } }).catch(function () { /* the map still shows what it has */ });
      }
    },

    ensureTiles: function (ctx) {
      var st = ctx.state, d = ctx.data, self = this;
      if (st.tiles || st.failed || !st.fitted) { return; }
      var size = st.map.getSize();
      if (!size.x || !size.y || ctx.body.closest('.dw.collapsed')) { return; }   // collapsed or hidden: no tiles
      var osm = d.tiles.mode === 'osm';
      st.tileStats = { ok: 0, err: 0 };
      st.tileKey = d.tiles.mode + '|' + d.tiles.url;
      st.tiles = L.tileLayer(d.tiles.url, {
        attribution: osm ? OSM_ATTRIBUTION : escapeText(d.tiles.attribution),
        maxZoom: 18, minZoom: 1,
        referrerPolicy: d.tiles.referrer_policy || (osm ? 'strict-origin-when-cross-origin' : 'no-referrer'),
        updateWhenIdle: true, updateWhenZooming: false, keepBuffer: 1, detectRetina: false, crossOrigin: false
      });
      st.tiles.on('tileload', function (e) {
        st.tileStats.ok++;
        if (osm && !st.probed) { st.probed = true; self.probe(ctx, e.tile.src); }
        else if (!osm && st.tileStats.ok >= 3) { report(ctx, 'ok'); }
      });
      st.tiles.on('tileerror', function () {
        st.tileStats.err++;
        if ((st.tileStats.err >= FAIL_ERRORS && st.tileStats.ok === 0) || st.tileStats.err >= FAIL_ERRORS_MIXED) { self.fail(ctx, 'error'); }
      });
      st.tiles.addTo(st.map);
    },

    // OpenStreetMap answers a blocked request with HTTP 200 and an "Access blocked" image marked uncacheable; real
    // tiles carry max-age. Re-read the tile just shown (from the browser cache when it can) and look at that header.
    probe: function (ctx, src) {
      var self = this;
      if (!window.fetch || !src) { return; }
      fetch(src, { mode: 'cors', credentials: 'omit', cache: 'force-cache', referrerPolicy: 'strict-origin-when-cross-origin' })
        .then(function (r) {
          var cc = (r.headers.get('cache-control') || '').toLowerCase();
          if (!r.ok || (/no-cache|no-store/.test(cc) && !/max-age=[1-9]/.test(cc))) { self.fail(ctx, 'blocked'); } else { report(ctx, 'ok'); }
        })
        .catch(function () { /* cannot tell (offline or CORS): tile errors still count */ });
    },

    fail: function (ctx, reason) {
      var st = ctx.state, d = ctx.data, h = U.h, self = this;
      if (st.failed) { return; }
      st.failed = reason;
      this.removeTiles(ctx);   // stop requesting
      report(ctx, reason);
      var panel = h('div', { class: 'map-fail', role: 'alert' },
        h('div', { class: 'map-fail-title' }, U.icon('map'), ' Map temporarily unavailable'),
        h('div', { text: 'The map provider could not be reached or denied access.' }),
        h('div', { class: 'small text-muted', text: REASONS[reason] || '' }),
        h('div', { class: 'd-flex flex-wrap gap-2 mt-2' },
          h('button', { type: 'button', class: 'btn btn-sm btn-secondary', on: { click: function () { self.retry(ctx); } } }, U.icon('rotate'), ' Retry'),
          h('button', { type: 'button', class: 'btn btn-sm btn-secondary', on: { click: function () { self.showList(ctx, true); } } }, U.icon('list'), ' View firewall locations as a list'),
          d.settings_href ? h('a', { class: 'btn btn-sm btn-link', href: d.settings_href, text: 'Map provider settings' }) : null));
      st.failPanel = panel;
      st.el.appendChild(panel);
      ctx.dash.live('Map temporarily unavailable');
    },

    retry: function (ctx) {
      var st = ctx.state;
      if (st.failPanel) { st.failPanel.remove(); st.failPanel = null; }
      st.failed = false;
      st.probed = false;
      st.reported = null;
      this.ensureTiles(ctx);
    },

    removeTiles: function (ctx) {
      var st = ctx.state;
      if (st.tiles) { st.tiles.off(); st.map.removeLayer(st.tiles); st.tiles = null; }
    },

    showList: function (ctx, on) {
      var st = ctx.state, h = U.h, self = this;
      st.listMode = !!on;
      if (st.listEl) { st.listEl.remove(); st.listEl = null; }
      st.el.classList.toggle('as-list', st.listMode);
      if (!st.listMode) { return; }
      st.listEl = h('div', { class: 'map-list-overlay' },
        h('div', { class: 'd-flex align-items-center px-3 py-1' }, h('span', { class: 'small text-muted', text: 'Firewall locations' }),
          h('button', { type: 'button', class: 'btn btn-sm btn-link ms-auto', on: { click: function () { self.showList(ctx, false); } } }, U.icon('map'), ' Show map')),
        locationsList(ctx));
      st.el.appendChild(st.listEl);
    },

    build: function (ctx) {
      var st = ctx.state, h = U.h, self = this;
      st.el = h('div', { class: 'dw-map', role: 'region', 'aria-label': 'Map of firewall locations' });
      var mapEl = h('div', { style: { position: 'absolute', inset: '0' } });
      st.el.appendChild(mapEl);
      st.note = h('div', { class: 'map-note', hidden: true });
      st.el.appendChild(st.note);
      var hint = h('div', { class: 'map-hint show', text: L.Browser.mobile ? 'Tap the map to pan and zoom it' : 'Click the map to zoom with the scroll wheel' });
      st.el.appendChild(hint);
      var tools = h('div', { class: 'map-tools' });
      var btn = function (ico, label, fn) { var b = h('button', { type: 'button', title: label, 'aria-label': label }, U.icon(ico)); b.addEventListener('click', function (e) { e.stopPropagation(); fn(); }); tools.appendChild(b); return b; };
      btn('expand', 'Fit all firewalls', function () { self.fit(ctx); });
      btn('house', 'Reset view', function () { var s = ctx.dash.settings().map; if (s && s.center) { st.map.setView(s.center, s.zoom); } else { self.fit(ctx); } });
      st.serverBtn = btn('server', 'Centre on the management server', function () { if (ctx.data.server) { st.map.setView([ctx.data.server.lat, ctx.data.server.lng], Math.max(st.map.getZoom(), 6)); } });
      btn('circle-half-stroke', 'Map style: automatic, dark, light', function () {
        var order = ['auto', 'dark', 'light'], cur = (ctx.item.config && ctx.item.config.map_theme) || 'auto';
        ctx.dash.setConfig(ctx.item, { map_theme: order[(order.indexOf(cur) + 1) % 3] });
      });
      btn('bookmark', 'Remember this view', function () {
        var c = st.map.getCenter();
        ctx.dash.saveSettings({ map: { center: [c.lat, c.lng], zoom: st.map.getZoom() } }, 'Map view remembered');
      });
      btn('list', 'Firewall locations as a list', function () { self.showList(ctx, !st.listMode); });
      st.el.appendChild(tools);
      var legend = h('div', { class: 'map-legend', 'aria-label': 'Legend' });
      TONES.forEach(function (t) { legend.appendChild(h('span', null, h('span', { class: 'dot ' + t[0], 'aria-hidden': 'true' }), t[1])); });
      legend.appendChild(h('span', null, h('span', { class: 'dot info', 'aria-hidden': 'true' }), 'Server'));
      st.el.appendChild(legend);
      ctx.body.replaceChildren(st.el);
      // No setView here: the view is set from the data, so no tiles are requested for a placeholder view.
      st.map = L.map(mapEl, { zoomControl: true, scrollWheelZoom: false, maxZoom: 18, minZoom: 1, dragging: !L.Browser.mobile, tap: false, worldCopyJump: true, attributionControl: true });
      // Neither the scroll wheel nor a one-finger drag moves the map until it is clicked or tapped, so scrolling the
      // page over it never zooms or pans it by accident.
      st.map.on('click focus', function () { st.map.scrollWheelZoom.enable(); st.map.dragging.enable(); hint.classList.remove('show'); });
      st.map.on('mouseout blur', function () { st.map.scrollWheelZoom.disable(); if (L.Browser.mobile) { st.map.dragging.disable(); } hint.classList.add('show'); });
      st.layer = L.markerClusterGroup ? L.markerClusterGroup({
        showCoverageOnHover: false, maxClusterRadius: 40, spiderfyOnMaxZoom: true,
        iconCreateFunction: function (cl) {
          var worst = 'healthy';
          cl.getAllChildMarkers().forEach(function (m) { if (RANK[m.options.tone] > RANK[worst]) { worst = m.options.tone; } });
          var div = document.createElement('div');
          div.className = 'mk-cluster ' + worst;
          div.textContent = String(cl.getChildCount());
          return L.divIcon({ html: div, className: '', iconSize: [30, 30] });
        }
      }) : L.layerGroup();
      st.layer.addTo(st.map);
      st.plain = L.layerGroup().addTo(st.map);
      st.fitted = false;
      st.failed = false;
      st.onTheme = function () { if (!ctx.item.config || !ctx.item.config.map_theme || ctx.item.config.map_theme === 'auto') { st.el.classList.toggle('map-dark', themeOf({}) === 'dark'); st.el.classList.toggle('map-light', themeOf({}) !== 'dark'); } };
      document.addEventListener('themechange', st.onTheme);
      // The page's Content-Security-Policy refusing the tile server shows up here, not as a normal error.
      st.onCsp = function (e) {
        var u = ctx.data && ctx.data.tiles && ctx.data.tiles.url;
        if (st.tiles && u && e.blockedURI && e.blockedURI.indexOf('http') === 0 && u.indexOf(e.blockedURI.split('/').slice(0, 3).join('/')) === 0) { self.fail(ctx, 'csp'); }
      };
      document.addEventListener('securitypolicyviolation', st.onCsp);
    },

    fit: function (ctx, instant) {
      var st = ctx.state, d = ctx.data, pts = d.points.map(function (p) { return [p.lat, p.lng]; });
      if (d.server && (ctx.item.config || {}).show_server !== false) { pts.push([d.server.lat, d.server.lng]); }
      var o = { animate: !instant };
      if (pts.length > 1) { st.map.fitBounds(pts, Object.assign({ padding: [24, 24], maxZoom: 10 }, o)); }
      else if (pts.length === 1) { st.map.setView(pts[0], 8, o); }
      else { st.map.setView([30, -40], 2, o); }
    },

    resize: function (ctx) {
      var st = ctx.state, self = this;
      if (!st.map) { return; }
      // Debounced: a drag-resize fires many observations; Leaflet only fetches tiles for newly visible area.
      clearTimeout(st.resizeTimer);
      st.resizeTimer = setTimeout(function () {
        if (!st.map) { return; }
        // Keep the centre (pan: true), so a remembered or chosen view stays put when the widget's size changes.
        st.map.invalidateSize({ pan: true, animate: false, debounceMoveend: true });
        self.ensureTiles(ctx);   // a widget that was collapsed or hidden gets its tiles once it has a size
      }, 150);
    },

    destroy: function (ctx) {
      var st = ctx.state;
      clearTimeout(st.resizeTimer);
      if (st.onTheme) { document.removeEventListener('themechange', st.onTheme); }
      if (st.onCsp) { document.removeEventListener('securitypolicyviolation', st.onCsp); }
      if (st.map) { st.map.remove(); }
      st.map = null;
      st.tiles = null;
      st.el = null;
    }
  };
})();
