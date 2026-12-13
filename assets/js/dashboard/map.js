/*
 * Locations map widget (3.103.0).
 *
 * Leaflet with clustering, a subdued tile style that follows the theme (or a fixed light/dark choice), and a view that
 * is kept across data refreshes: the map fits the firewalls once, then only moves when the user asks (fit all, reset,
 * centre on the management server). Scroll-wheel zoom stays off until the map is clicked, so scrolling the dashboard
 * never zooms it by accident. Popups are DOM nodes built from text. Tiles come from OpenStreetMap unless an
 * administrator configured another provider; the browser only asks the tile server for map squares (zoom, x, y) and
 * never sends firewall names, addresses or customers to it. Details: docs/DASHBOARD.md.
 */
(function () {
  'use strict';
  var D = window.OPNDash = window.OPNDash || {};
  var R = D.renderers = D.renderers || {};
  var U = D.util;
  var TONES = [['healthy', 'Healthy', '✓'], ['warning', 'Warning', '!'], ['degraded', 'Degraded', '!'], ['critical', 'Offline or critical', '✕'], ['unknown', 'Stale or unknown', '?']];
  var RANK = { critical: 4, degraded: 3, warning: 2, unknown: 1, healthy: 0 };
  var GLYPH = { healthy: '', warning: '!', degraded: '!', critical: '✕', unknown: '?' };

  function themeOf(cfg) {
    var t = (cfg && cfg.map_theme) || 'auto';
    if (t === 'auto') { t = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light'; }
    return t;
  }

  function popup(p) {
    var h = U.h;
    var status = { online: 'Online', stale: 'Stale', offline: 'Offline', unknown: 'Never seen' }[p.status] || p.status;
    var dl = h('dl');
    [['Customer', p.customer || '—'], ['Site', p.site || '—'], ['Platform', p.platform], ['Status', status], ['Health', p.health + '%'],
     ['Last check-in', p.seen ? U.ago(p.seen) : 'Never'], ['Open incidents', String(p.alerts)]].forEach(function (kv) {
      dl.appendChild(h('dt', { text: kv[0] }));
      dl.appendChild(h('dd', { text: kv[1] }));
    });
    return h('div', { class: 'map-pop' }, h('strong', { text: p.name }), p.place ? h('div', { class: 'text-muted', text: p.place }) : null, dl,
      U.link('View firewall', '/firewall_details.php?id=' + encodeURIComponent(p.id)));
  }

  R.map = {
    render: function (ctx) {
      var st = ctx.state, d = ctx.data, cfg = ctx.item.config || {};
      if (!window.L) { ctx.body.replaceChildren(U.stateEl('error', 'The map library did not load.', 'triangle-exclamation')); return; }
      if (!st.map || !ctx.body.contains(st.el)) { this.build(ctx); }
      st.el.classList.toggle('map-dark', themeOf(cfg) === 'dark');
      st.el.classList.toggle('map-light', themeOf(cfg) !== 'dark');
      if (st.tileUrl !== d.tiles.url) {
        if (st.tiles) { st.map.removeLayer(st.tiles); }
        // Leaflet renders attribution as HTML: the configured text is escaped first.
        var attr = String(d.tiles.attribution || '').replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
        st.tiles = L.tileLayer(d.tiles.url, { attribution: attr, maxZoom: 18, referrerPolicy: 'no-referrer' }).addTo(st.map);
        st.tileUrl = d.tiles.url;
      }
      // Markers: replace in place; never move the view on a refresh.
      st.layer.clearLayers();
      if (st.server) { st.map.removeLayer(st.server); st.server = null; }
      var useCluster = cfg.cluster !== false;
      var target = useCluster ? st.layer : st.plain;
      st.plain.clearLayers();
      d.points.forEach(function (p) {
        var m = L.marker([p.lat, p.lng], {
          icon: L.divIcon({ className: '', html: '', iconSize: [16, 16], iconAnchor: [8, 8] }),
          title: p.name + ' (' + p.tone + ')', alt: p.name, keyboard: true, tone: p.tone
        });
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
      // Firewalls without coordinates: once per page, ask the existing location endpoint to fill them in (it geolocates
      // a few WAN addresses per call, cached, exactly as the map did before 3.103.0), then redraw.
      if (d.unlocated && !st.locateAsked) {
        st.locateAsked = true;
        fetch('/api/get_map_locations.php', { credentials: 'same-origin' }).then(function (r) { return r.ok ? r.json() : null; })
          .then(function (j) { if (j && j.success) { ctx.dash.refreshWidget(ctx.item); } }).catch(function () { /* the map still shows what it has */ });
      }
      if (!st.fitted) {
        var saved = ctx.dash.settings().map;
        if (saved && saved.center && saved.zoom) { st.map.setView(saved.center, saved.zoom); }
        else { this.fit(ctx); }
        st.fitted = true;
      }
      setTimeout(function () { st.map.invalidateSize(); }, 0);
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
      st.el.appendChild(tools);
      var legend = h('div', { class: 'map-legend', 'aria-label': 'Legend' });
      TONES.forEach(function (t) { legend.appendChild(h('span', null, h('span', { class: 'dot ' + t[0], 'aria-hidden': 'true' }), t[1])); });
      legend.appendChild(h('span', null, h('span', { class: 'dot info', 'aria-hidden': 'true' }), 'Server'));
      st.el.appendChild(legend);
      ctx.body.replaceChildren(st.el);
      st.map = L.map(mapEl, { zoomControl: true, scrollWheelZoom: false, maxZoom: 18, minZoom: 1, dragging: !L.Browser.mobile, tap: false, worldCopyJump: true, attributionControl: true }).setView([30, -40], 2);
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
      st.tileUrl = null;
      st.onTheme = function () { if (!ctx.item.config || !ctx.item.config.map_theme || ctx.item.config.map_theme === 'auto') { st.el.classList.toggle('map-dark', themeOf({}) === 'dark'); st.el.classList.toggle('map-light', themeOf({}) !== 'dark'); } };
      document.addEventListener('themechange', st.onTheme);
    },
    fit: function (ctx) {
      var st = ctx.state, d = ctx.data, pts = d.points.map(function (p) { return [p.lat, p.lng]; });
      if (d.server && (ctx.item.config || {}).show_server !== false) { pts.push([d.server.lat, d.server.lng]); }
      if (pts.length > 1) { st.map.fitBounds(pts, { padding: [24, 24], maxZoom: 10 }); }
      else if (pts.length === 1) { st.map.setView(pts[0], 8); }
    },
    resize: function (ctx) { if (ctx.state.map) { ctx.state.map.invalidateSize(); } },
    destroy: function (ctx) {
      var st = ctx.state;
      if (st.onTheme) { document.removeEventListener('themechange', st.onTheme); }
      if (st.map) { st.map.remove(); }
      st.map = null;
    }
  };
})();
