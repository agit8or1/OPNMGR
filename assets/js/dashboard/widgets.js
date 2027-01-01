/*
 * Dashboard widget renderers (3.103.0).
 *
 * A renderer draws one widget's body from the JSON its data provider returned (inc/dashboard/data.php):
 *   OPNDash.renderers[name] = { render(ctx), resize?(ctx), destroy?(ctx) }
 *   ctx = { body, data, item, def, state, dash, setFoot(node|null), width, height }
 * Everything is built with DOM methods and textContent: data is never inserted as HTML, and links are only followed
 * when they are site-relative paths. state persists across refreshes (scroll positions, sort, expanded groups).
 * To add a widget type, register a renderer here (or use a generic one) and see docs/DASHBOARD.md.
 */
(function () {
  'use strict';
  var D = window.OPNDash = window.OPNDash || {};
  var R = D.renderers = D.renderers || {};

  // --- helpers ----------------------------------------------------------------------------------------------------
  function safeHref(u) { return typeof u === 'string' && u.charAt(0) === '/' && u.charAt(1) !== '/' && u.indexOf('\\') < 0 ? u : null; }
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) { return; }
        if (k === 'text') { el.textContent = String(v); }
        else if (k === 'class') { el.className = v; }
        else if (k === 'on') { Object.keys(v).forEach(function (ev) { el.addEventListener(ev, v[ev]); }); }
        else if (k === 'href') { var s = safeHref(v); if (s) { el.setAttribute('href', s); } }
        else if (k === 'style') { Object.keys(v).forEach(function (p) { el.style.setProperty(p, v[p]); }); }
        else { el.setAttribute(k, v === true ? '' : String(v)); }
      });
    }
    for (var i = 2; i < arguments.length; i++) { append(el, arguments[i]); }
    return el;
  }
  function append(el, c) {
    if (c === null || c === undefined || c === false) { return; }
    if (Array.isArray(c)) { c.forEach(function (x) { append(el, x); }); return; }
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  function icon(name, cls) { return h('i', { class: 'fas fa-' + name + (cls ? ' ' + cls : ''), 'aria-hidden': 'true' }); }
  function link(text, href, cls, title) { var s = safeHref(href); return s ? h('a', { href: s, class: cls || null, title: title || null, text: text }) : h('span', { class: cls || null, title: title || null, text: text }); }
  function ago(iso) {
    if (!iso) { return ''; }
    var s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) { return 'just now'; }
    if (s < 3600) { return Math.floor(s / 60) + 'm ago'; }
    if (s < 86400) { return Math.floor(s / 3600) + 'h ago'; }
    if (s < 86400 * 60) { return Math.floor(s / 86400) + 'd ago'; }
    return new Date(iso).toLocaleDateString();
  }
  function exact(iso) { return iso ? new Date(iso).toLocaleString() : ''; }
  function timeEl(iso) { return iso ? h('time', { datetime: iso, title: exact(iso), text: ago(iso) }) : h('span', { class: 'text-muted', text: '—' }); }
  function toneOf(v) { return ['success', 'warning', 'danger', 'info', 'neutral'].indexOf(v) >= 0 ? v : 'neutral'; }
  function stateEl(cls, text, ico) { return h('div', { class: 'dw-state ' + (cls || ''), role: cls === 'error' ? 'alert' : null }, ico ? icon(ico) : null, text); }
  function tip(text, explain) {
    return h('span', { class: 'tip', tabindex: '0', title: explain, 'aria-label': text + '. ' + explain }, text + ' ', icon('circle-info'));
  }
  function keepScroll(ctx, sel, fn) {
    var el = sel ? ctx.body.querySelector(sel) : ctx.body;
    var top = el ? el.scrollTop : 0;
    fn();
    var el2 = sel ? ctx.body.querySelector(sel) : ctx.body;
    if (el2) { el2.scrollTop = top; }
  }
  // ui.accessibility: a widget body is redrawn on every refresh and toggle. When keyboard focus was inside it, focus goes
  // to the same control in the new body (same tag, key, name and link), or else to the widget heading, instead of
  // falling back to the top of the page.
  function focusKey(el) {
    return [el.tagName, el.getAttribute('data-att-key') || el.getAttribute('aria-label') || el.textContent.trim(), el.getAttribute('href') || ''].join('|');
  }
  function swap(ctx, node) {
    var a = document.activeElement;
    var key = a && a !== ctx.body && ctx.body.contains(a) ? focusKey(a) : null;
    ctx.body.replaceChildren(node);
    if (key === null) { return; }
    var same = Array.prototype.find.call(ctx.body.querySelectorAll('a[href], button, input, select, textarea, [tabindex]'), function (e) { return focusKey(e) === key; });
    var head = ctx.body.closest('.dw') ? ctx.body.closest('.dw').querySelector('.dw-head') : null;
    if (same) { same.focus({ preventScroll: true }); } else if (head) { head.focus({ preventScroll: true }); }
  }
  function healthTone(n) { return n >= 80 ? 'success' : (n >= 50 ? 'warning' : 'danger'); }
  var loading = {};
  function loadScript(src, cb) {
    if (loading[src]) { loading[src].push(cb); return; }
    loading[src] = [cb];
    var sc = document.createElement('script');
    sc.src = src;
    sc.onload = function () { loading[src].forEach(function (f) { f(); }); };
    document.head.appendChild(sc);
  }
  D.util = { h: h, icon: icon, link: link, ago: ago, exact: exact, timeEl: timeEl, safeHref: safeHref, tip: tip, toneOf: toneOf, stateEl: stateEl };

  // --- Needs attention --------------------------------------------------------------------------------------------
  var SEV_WORD = { critical: 'Critical', high: 'High', warning: 'Warning', info: 'Info' };
  var SEV_ICON = { critical: 'circle-exclamation', high: 'triangle-exclamation', warning: 'triangle-exclamation', info: 'circle-info' };
  R.attention = {
    render: function (ctx) {
      var d = ctx.data, st = ctx.state;
      st.open = st.open || {};
      if (!d.rows || !d.rows.length) {
        swap(ctx, stateEl('ok', 'Nothing needs attention: no open incidents, outages, failed backups or unacknowledged drift in view.', 'circle-check'));
        ctx.setFoot(null);
        ctx.dash.autoHeight(ctx.item, 1);
        return;
      }
      var list = h('div', { class: 'att-list', role: 'list' });
      d.rows.forEach(function (r) {
        var row = h('div', { class: 'att-row' + (r.acknowledged ? ' acked' : ''), role: 'listitem' });
        row.appendChild(h('span', { class: 'sev ' + r.severity }, icon(SEV_ICON[r.severity] || 'circle-info'), SEV_WORD[r.severity] || r.severity));
        var main = h('div', { class: 'att-main' });
        main.appendChild(h('span', { class: 'att-cat', text: r.category }));
        main.appendChild(link(r.text, r.href, 'att-text', r.text));
        var where = [r.customer, r.firewall].filter(Boolean).join(' · ');
        if (where) { main.appendChild(h('span', { class: 'att-where', text: where })); }
        row.appendChild(main);
        var side = h('div', { class: 'att-side' });
        if (r.when) { side.appendChild(timeEl(r.when)); }
        if (r.acknowledged && r.incident_id) { side.appendChild(h('span', { class: 'status-badge tone-neutral', title: r.acknowledged_by ? 'Acknowledged by ' + r.acknowledged_by : 'Acknowledged', text: 'Ack' })); }
        if (r.incident_id && !r.acknowledged && d.can_ack) {
          side.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-secondary dash-action', text: 'Acknowledge',
            on: { click: function (e) { e.stopPropagation(); ctx.dash.acknowledge(r.incident_id, e.currentTarget); } } }));
        }
        // 3.148.0: Dismiss acknowledges a drift finding (one firewall); with several, each firewall has its own.
        var canDismiss = function (x) { return x.dismiss && d.can_dismiss && d.can_dismiss[x.dismiss] && x.firewall_id; };
        var dismissBtn = function (x, label) {
          return h('button', { type: 'button', class: 'btn btn-sm btn-secondary dash-action', text: 'Dismiss', title: 'Acknowledge the drift on ' + (x.firewall || 'this firewall') + '. The baseline is not changed.',
            'aria-label': 'Dismiss ' + label,
            on: { click: function (e) { e.preventDefault(); e.stopPropagation(); ctx.dash.dismiss(x.dismiss, x.firewall_id, e.currentTarget); } } });
        };
        if (canDismiss(r)) { side.appendChild(dismissBtn(r, r.category + ' on ' + (r.firewall || 'this firewall'))); }
        if (r.children && r.children.length) {
          var open = !!st.open[r.key];
          // data-att-key: the list is redrawn on toggle, and swap() puts focus back on this row's new toggle.
          var btn = h('button', { type: 'button', class: 'att-toggle', 'aria-expanded': open ? 'true' : 'false', text: open ? 'Hide' : 'Show ' + r.children.length,
            'data-att-key': r.key,
            on: { click: function () { st.open[r.key] = !st.open[r.key]; R.attention.render(ctx); } } });
          side.appendChild(btn);
        } else if (safeHref(r.href)) {
          side.appendChild(h('a', { href: r.href, class: 'btn btn-sm btn-secondary', text: 'View' }));
        }
        row.appendChild(side);
        if (r.children && r.children.length && st.open[r.key]) {
          var ul = h('ul', { class: 'att-children' });
          r.children.forEach(function (c) {
            ul.appendChild(h('li', null, c.firewall ? link(c.firewall, c.href, 'fw-semibold') : null, link(c.text, c.href), c.when ? timeEl(c.when) : null,
              canDismiss(c) ? dismissBtn(c, r.category + ' on ' + c.firewall) : null));
          });
          row.appendChild(ul);
        }
        list.appendChild(row);
      });
      keepScroll(ctx, null, function () { swap(ctx, list); });
      var more = d.total > d.rows.length ? d.total - d.rows.length : 0;
      ctx.setFoot(h('div', { class: 'dw-foot' }, h('span', { text: d.total + ' item' + (d.total === 1 ? '' : 's') + (d.critical ? ', ' + d.critical + ' critical' : '') + (more ? ' (' + more + ' more)' : '') }),
        d.all_href && d.rows.some(function (r) { return r.incident_id; }) ? link('View all incidents', d.all_href) : null));
      ctx.dash.autoHeight(ctx.item, Math.min(d.rows.length, 5));
    }
  };

  // --- Firewall inventory ---------------------------------------------------------------------------------------------
  var STATUS = { online: ['Online', 'success'], stale: ['Stale', 'warning'], offline: ['Offline', 'danger'], unknown: ['Never seen', 'neutral'] };
  var INV_COLS = {
    status: { label: 'Status', sort: 'status', cell: function (r) { var s = STATUS[r.status] || STATUS.unknown; return h('span', { class: 'd-inline-flex align-items-center gap-1' }, h('span', { class: 'dot ' + r.status, 'aria-hidden': 'true' }), s[0]); } },
    firewall: { label: 'Firewall', sort: 'firewall', cell: function (r, ctx) {
      var wrap = h('span', { class: 'd-inline-flex flex-nowrap align-items-center gap-1' });
      if (!ctx.data.presentation) {
        wrap.appendChild(h('button', { type: 'button', class: 'star' + (r.favorite ? ' on' : ''), 'aria-pressed': r.favorite ? 'true' : 'false', title: r.favorite ? 'Remove from favourites' : 'Add to favourites',
          'aria-label': (r.favorite ? 'Remove ' : 'Add ') + r.firewall + (r.favorite ? ' from' : ' to') + ' favourites',
          on: { click: function (e) { e.stopPropagation(); ctx.dash.favorite(r.id, !r.favorite, function () { r.favorite = !r.favorite; R.inventory.render(ctx); }); } } }, icon('star')));
      }
      var name = h('span', null, link(r.firewall, '/firewall_details.php?id=' + encodeURIComponent(r.id), 'fw-name', r.firewall));
      if (r.wan && ctx.state.wide) { name.appendChild(h('span', { class: 'sub', text: r.wan })); }
      wrap.appendChild(name);
      // 3.143.1: no OS version column (narrow set, or columns chosen without it): the update and reboot marks go by the name.
      if (ctx.state.cols && ctx.state.cols.indexOf('version') < 0) { [updateMark(r), rebootMark(r)].forEach(function (m) { if (m) { wrap.appendChild(m); } }); }
      // 3.108.2: Details and Launch sit next to the name, so they are visible however far the table scrolls.
      if (!ctx.data.presentation) { wrap.appendChild(invButtons(r)); }
      return wrap;
    } },
    // 3.133.0: the security profile that applies, coloured by compliance (Match, Not applied yet, Drifted ...).
    profile: { label: 'Security profile', cell: function (r, ctx) {
      if (!r.profile) { return h('span', { class: 'text-muted', text: 'None' }); }
      // 3.143.0: not pushed yet pulses.
      var a = h('a', { class: 'status-badge tone-' + r.profile.tone + (r.profile.state === 'pending' ? ' status-pulse' : '') + ' text-decoration-none', href: '/security_profile.php?id=' + encodeURIComponent(r.profile.id),
        title: r.profile.name + ': ' + r.profile.label, 'aria-label': 'Security profile ' + r.profile.name + ', ' + r.profile.label, text: r.profile.name });
      // 3.144.0: push it from here (not applied yet, drifted), or show that it is on its way.
      if (r.profile.pushing) {
        return h('span', { class: 'd-inline-flex align-items-center gap-1' }, a,
          h('a', { class: 'status-badge tone-warning status-pulse text-decoration-none', href: '/firewall_details.php?id=' + encodeURIComponent(r.id) + '#security', text: 'Pushing' }));
      }
      if (r.profile.can_push && !ctx.data.presentation) {
        return h('span', { class: 'd-inline-flex align-items-center gap-1' }, a, pushButton(r));
      }
      return a;
    } },
    customer: { label: 'Customer', sort: 'customer', cell: function (r) { return r.customer || h('span', { class: 'text-muted', text: 'Unassigned' }); } },
    site: { label: 'Site', sort: 'site', cell: function (r) { return r.site || '—'; } },
    platform: { label: 'Platform', sort: 'platform', cell: function (r) { return r.platform || '—'; } },
    // 3.143.1: a firewall with an update waiting says so in its OS version cell, which is never dropped to fit (the
    // Updates column often was, and the narrow set has no Updates column at all). 3.152.2: so does one that needs a reboot.
    version: { label: 'OS version', sort: 'version', cell: function (r) {
      var v = h('span', { class: 'd-inline-flex align-items-center flex-wrap gap-1' }, r.version || '—');
      [updateMark(r), rebootMark(r)].forEach(function (m) { if (m) { v.appendChild(m); } });
      return v;
    } },
    wan: { label: 'WAN', cell: function (r) { return h('span', { class: 'font-monospace', text: r.wan || '—' }); } },
    health: { label: 'Health', sort: 'health', cell: function (r) {
      var t = healthTone(r.health);
      var a = h('a', { class: 'health-cell', href: '/firewall_health.php?firewall=' + encodeURIComponent(r.id), title: r.health_tip || null });
      a.appendChild(h('span', { class: 'meter', 'aria-hidden': 'true' }, h('span', { class: t, style: { width: r.health + '%' } })));
      a.appendChild(h('span', { class: 'num', text: r.health + '%' }));
      if (r.health_grade) { a.appendChild(h('span', { class: 'health-grade-label tone-text-' + t, text: r.health_grade })); }
      return a;
    } },
    scan: { label: 'Scan', title: 'Grade from the most recent configuration scan. Health and this measure different things.', cell: function (r) {
      if (!r.scan) { return h('span', { class: 'text-muted small', title: 'This firewall has never been scanned', text: 'Not scanned' }); }
      var g = r.scan.grade.charAt(0), t = (g === 'A' || g === 'B') ? 'success' : (g === 'C' ? 'warning' : 'danger');
      return h('a', { class: 'scan-badge ' + (r.scan.old ? 'neutral' : t), href: '/ai_reports.php?report_id=' + encodeURIComponent(r.scan.report_id),
        title: 'Security score ' + r.scan.score + ', risk ' + r.scan.risk + ', scanned ' + r.scan.at, text: r.scan.grade + (r.scan.old ? ' (old)' : '') });
    } },
    // 3.111.0: utilisation since the previous check-in (agent 1.9.3); n/a for older agents or a stale reading.
    cpu: { label: 'CPU', sort: 'cpu', cell: function (r) { return r.cpu === null || r.cpu === undefined ? tip('n/a', 'Not reported: needs agent 1.9.3 or later.') : pctCell(r.cpu); } },
    memory: { label: 'Memory', sort: 'memory', cell: function (r) { return pctCell(r.memory); } },
    disk: { label: 'Disk', sort: 'disk', cell: function (r) { return pctCell(r.disk); } },
    gateway: { label: 'Gateway', cell: function (r) {
      if (!r.gateway.total) { return h('span', { class: 'text-muted', text: '—' }); }
      return r.gateway.down ? h('span', { class: 'tone-text-danger' }, icon('arrow-down'), ' ' + r.gateway.down + ' down') : h('span', { class: 'tone-text-success' }, icon('check'), ' Up');
    } },
    vpn: { label: 'VPN', cell: function (r) {
      if (!r.vpn.total) { return h('span', { class: 'text-muted', text: '—' }); }
      if (r.vpn.monitored_down) { return h('span', { class: 'tone-text-danger', title: 'Monitored tunnels down' }, icon('link-slash'), ' ' + r.vpn.monitored_down + ' down'); }
      if (r.vpn.down) { return h('span', { class: 'text-muted', title: 'Tunnels down that do not alert (client or switched off)' }, r.vpn.total - r.vpn.down + '/' + r.vpn.total + ' up'); }
      return h('span', { class: 'tone-text-success' }, icon('check'), ' ' + r.vpn.total + ' up');
    } },
    updates: { label: 'Updates', cell: function (r) {
      var out = h('span', { class: 'd-inline-flex gap-1' });
      if (r.updates && r.can_update) { out.appendChild(updateButton(r)); }
      else if (r.updates) { out.appendChild(h('span', { class: 'status-badge tone-info', title: r.available_version ? 'Available: ' + r.available_version : null, text: 'Update' })); }
      if (r.reboot) { out.appendChild(h('span', { class: 'status-badge tone-warning', text: 'Reboot' })); }
      if (!r.updates && !r.reboot) { out.appendChild(h('span', { class: 'text-muted', text: '—' })); }
      return out;
    } },
    backup: { label: 'Backup', cell: function (r) {
      if (r.backup.status === 'failed') { return h('span', { class: 'tone-text-danger' }, icon('circle-xmark'), ' Failed'); }
      return r.backup.at ? timeEl(r.backup.at) : h('span', { class: 'text-muted', text: 'Never' });
    } },
    drift: { label: 'Drift', cell: function (r) { return r.drift ? h('a', { href: '/config_drift.php?firewall=' + encodeURIComponent(r.id), class: 'status-badge tone-warning', text: 'Drift' }) : h('span', { class: 'text-muted', text: '—' }); } },
    seen: { label: 'Last seen', sort: 'seen', cell: function (r) { return r.seen ? timeEl(r.seen) : h('span', { class: 'text-muted', text: 'Never' }); } },
    alerts: { label: 'Alerts', sort: 'alerts', end: true, cell: function (r) { return r.alerts ? h('a', { href: '/incidents.php', class: r.critical ? 'tone-text-danger fw-semibold' : 'tone-text-warning', text: String(r.alerts) }) : h('span', { class: 'text-muted', text: '0' }); } },
    agent: { label: 'Agent', cell: function (r, ctx) {
      var s = h('span', null, 'v' + (r.agent || '?'));
      var pub = ctx.data.agent_published;
      if (r.agent && pub && r.agent !== pub) {
        var a = h('a', { href: '/settings.php#agent_auto_promote', class: 'agent-upgrade', title: 'v' + pub + ' is published; rollout stage is ' + ctx.data.rollout_stage }, '→ ' + pub);
        if (ctx.data.rollout_stage === 'held') { a.appendChild(h('span', { class: 'agent-held', text: 'held' })); }
        s.appendChild(a);
      }
      return s;
    } },
    actions: { label: '', cell: function (r) { return invButtons(r); } }
  };
  // Update button (3.128.0): confirms, then queues the firewall's update as a tracked command. It was a label, so a
  // click fell through to the row and opened the firewall's page instead.
  function updateButton(r) {
    var b = h('button', { type: 'button', class: 'btn btn-info btn-xs inv-btn inv-update', title: 'Install the waiting update on ' + r.firewall + (r.available_version ? ' (' + r.available_version + ')' : ''),
      'aria-label': 'Install the waiting update on ' + r.firewall,
      on: { click: function (e) {
        e.stopPropagation();
        var ask = window.opnmgrConfirm ? window.opnmgrConfirm({ title: 'Update ' + r.firewall + '?', confirmLabel: 'Queue update',
          message: 'Queue the firmware and package update' + (r.available_version ? ' to ' + r.available_version : '') + ' on ' + r.firewall
                   + '. The agent installs it on its next check-in; the firewall may reboot.' }) : Promise.resolve(window.confirm('Update ' + r.firewall + '?'));
        ask.then(function (yes) {
          if (!yes) { return; }
          b.disabled = true;
          D.core.api('/api/update_firewall.php', { firewall_id: r.id, update_type: 'full' }).then(function (j) {
            D.core.toast(j.message || (j.success ? 'Update queued' : 'The update could not be queued'), !j.success);
            if (j.success) { b.textContent = 'Queued'; } else { b.disabled = false; }
          }).catch(function (err) { b.disabled = false; D.core.toast(err.message || 'The update could not be queued', true); });
        });
      } } }, icon('download'), h('span', { text: 'Update' }));
    return b;
  }
  // 3.144.0: push the firewall's security profile (api/profile_push.php: fresh backup, plan, push when ready).
  function pushButton(r) {
    var b = h('button', { type: 'button', class: 'btn btn-primary btn-xs inv-btn', title: 'Push ' + r.profile.name + ' to ' + r.firewall,
      'aria-label': 'Push security profile ' + r.profile.name + ' to ' + r.firewall,
      on: { click: function (e) {
        e.stopPropagation();
        var ask = window.opnmgrConfirm ? window.opnmgrConfirm({ title: 'Push ' + r.profile.name + ' to ' + r.firewall + '?', confirmLabel: 'Push',
          message: 'OPNManager gets a fresh backup, builds the plan and pushes it if it has no blocker. The firewall takes a backup first and rolls back on its own if it stops checking in.' })
          : Promise.resolve(window.confirm('Push ' + r.profile.name + ' to ' + r.firewall + '?'));
        ask.then(function (yes) {
          if (!yes) { return; }
          b.disabled = true;
          D.core.api('/api/profile_push.php', { firewall_id: r.id }).then(function (j) {
            D.core.toast(j.message || (j.success ? 'Pushing' : 'It could not be pushed'), !j.success);
            if (j.success) { b.textContent = 'Pushing'; b.className = 'status-badge tone-warning status-pulse'; } else { b.disabled = false; }
          }).catch(function (err) { b.disabled = false; D.core.toast(err.message || 'It could not be pushed', true); });
        });
      } } }, icon('paper-plane'), h('span', { text: 'Push' }));
    return b;
  }
  // Small Details / Launch buttons for one firewall row (3.108.2). Launch opens the remote session in a full-size window
  // and is only offered where it can work (administrators, OPNsense).
  function invButtons(r) {
    var wrap = h('span', { class: 'd-inline-flex flex-nowrap gap-1 dash-action text-nowrap ms-1' },
      h('a', { href: '/firewall_details.php?id=' + encodeURIComponent(r.id), class: 'btn btn-secondary btn-xs inv-btn', title: 'View details of ' + r.firewall,
               'aria-label': 'View details of ' + r.firewall }, icon('circle-info'), h('span', { text: 'Details' })));
    if (r.launch) {
      wrap.appendChild(h('button', { type: 'button', class: 'btn btn-primary btn-xs inv-btn', title: 'Open a remote session to ' + r.firewall,
        'aria-label': 'Launch a remote session to ' + r.firewall,
        on: { click: function (e) {
          e.stopPropagation();
          var w = window.open('/firewall_proxy_ondemand.php?id=' + encodeURIComponent(r.id), '_blank',
            'width=' + screen.availWidth + ',height=' + screen.availHeight + ',left=0,top=0,resizable=yes,scrollbars=yes');
          if (!w) { alert('Pop-up blocked. Allow pop-ups for this site to open remote sessions.'); }
        } } }, icon('arrow-up-right-from-square'), h('span', { text: 'Launch' })));
    }
    return wrap;
  }
  function pctCell(v) {
    if (v === null || v === undefined) { return tip('n/a', 'Not reported by this firewall\'s agent yet.'); }
    var t = v > 90 ? 'danger' : (v > 80 ? 'warning' : 'success');
    return h('span', { class: 'd-inline-flex align-items-center gap-1' }, h('span', { class: 'meter', 'aria-hidden': 'true' }, h('span', { class: t, style: { width: Math.round(v) + '%' } })), h('span', { class: 'num', text: Math.round(v) + '%' }));
  }
  // 3.143.1: "update available" mark for the OS version cell (or next to the name when there is no version column).
  function updateMark(r) {
    if (!r.updates) { return null; }
    var what = r.available_version ? 'Update to ' + r.available_version + ' available' : 'Update available';
    return h('a', { class: 'status-badge tone-warning text-decoration-none inv-update-mark', href: '/fleet_updates.php', title: what, 'aria-label': r.firewall + ': ' + what },
      icon('circle-arrow-up', 'me-1'), r.available_version ? r.available_version : 'Update');
  }
  // 3.152.2: "reboot needed" mark, in the same places; it was only in the Updates column, which is dropped to fit.
  function rebootMark(r) {
    if (!r.reboot) { return null; }
    var what = 'Reboot needed to finish an update';
    return h('a', { class: 'status-badge tone-danger text-decoration-none inv-reboot-mark', href: '/firewall_details.php?id=' + encodeURIComponent(r.id), title: what, 'aria-label': r.firewall + ': ' + what },
      icon('power-off', 'me-1'), 'Reboot');
  }
  var COLS_NARROW = ['status', 'firewall', 'health', 'seen'];
  var COLS_DEFAULT = ['status', 'firewall', 'profile', 'customer', 'version', 'health', 'gateway', 'vpn', 'updates', 'seen'];
  var COLS_WIDE = ['status', 'firewall', 'profile', 'customer', 'site', 'platform', 'version', 'health', 'scan', 'memory', 'disk', 'gateway', 'vpn', 'updates', 'backup', 'drift', 'seen', 'alerts', 'agent'];
  function invColumns(ctx) {
    var chosen = (ctx.item.config && ctx.item.config.columns) || [];
    if (chosen.length) { return chosen.filter(function (c) { return INV_COLS[c]; }); }
    var w = ctx.width || 800;
    ctx.state.wide = w >= 1250;
    if (w < 560) { return COLS_NARROW; }
    if (w < 1250) { return COLS_DEFAULT; }
    if (w < 1650) { return ['status', 'firewall', 'profile', 'customer', 'site', 'version', 'health', 'scan', 'gateway', 'vpn', 'updates', 'backup', 'seen', 'alerts']; }
    return COLS_WIDE;
  }
  // 3.120.0: the automatic column sets are chosen by width, but real cell widths (names, buttons, meters) vary, so the
  // table could still need a horizontal scroll. After rendering, the least important automatic columns are dropped,
  // in this order, until the table fits. Status, firewall, OS version and health are never dropped; columns the user
  // chose explicitly are never touched.
  var INV_DROP_ORDER = ['alerts', 'drift', 'agent', 'backup', 'scan', 'site', 'platform', 'disk', 'memory', 'cpu', 'gateway', 'updates', 'vpn', 'customer'];   // never dropped: status, firewall, security profile (3.133.0), OS version, health, last seen (3.144.1)
  function invFit(ctx, wrap, table, cols) {
    var chosen = (ctx.item.config && ctx.item.config.columns) || [];
    ctx.state.dropped = 0;
    ctx.state.renderWidth = ctx.width || 0;
    if (chosen.length || !table || !wrap.clientWidth) { return; }
    for (var i = 0; i < INV_DROP_ORDER.length && wrap.scrollWidth > wrap.clientWidth + 1; i++) {
      var idx = cols.indexOf(INV_DROP_ORDER[i]);
      if (idx < 0) { continue; }
      Array.prototype.forEach.call(table.rows, function (tr) { if (tr.cells[idx]) { tr.removeChild(tr.cells[idx]); } });
      cols.splice(idx, 1);
      ctx.state.dropped++;
    }
  }
  R.inventory = {
    render: function (ctx) {
      var d = ctx.data, st = ctx.state, p = st.params = st.params || {};
      var root = h('div', { class: 'd-flex flex-column flex-nowrap h-100' });   // nowrap: phone rules wrap flex containers, which moved the table beside the toolbar
      // toolbar
      var tools = h('div', { class: 'inv-tools' });
      var search = h('input', { type: 'search', class: 'form-control', placeholder: 'Search', 'aria-label': 'Search firewalls', value: p.q || '' });
      var deb;
      search.addEventListener('input', function () { clearTimeout(deb); deb = setTimeout(function () { p.q = search.value; p.page = 1; st.focusSearch = true; ctx.dash.refreshWidget(ctx.item); }, 300); });
      tools.appendChild(search);
      function sel(label, key, options, cls) {
        var s = h('select', { class: 'form-select ' + (cls || ''), 'aria-label': label });
        options.forEach(function (o) { var op = h('option', { value: o[0], text: o[1] }); if (String(p[key] || '') === String(o[0])) { op.selected = true; } s.appendChild(op); });
        s.addEventListener('change', function () { p[key] = s.value; p.page = 1; ctx.dash.refreshWidget(ctx.item); });
        return s;
      }
      tools.appendChild(sel('Status', 'status', [['', 'Any status'], ['online', 'Online'], ['stale', 'Stale'], ['offline', 'Offline'], ['unknown', 'Never seen']]));
      if (d.facets && d.facets.customers.length > 1) { tools.appendChild(sel('Customer', 'customer_id', [['', 'All customers']].concat(d.facets.customers.map(function (c) { return [c.id, c.name]; })), 'opt')); }
      if (d.facets && d.facets.sites.length > 1) { tools.appendChild(sel('Site', 'site_id', [['', 'All sites']].concat(d.facets.sites.map(function (c) { return [c.id, c.name]; })), 'opt')); }
      if (d.facets && d.facets.platforms.length > 1) { tools.appendChild(sel('Platform', 'platform', [['', 'All platforms']].concat(d.facets.platforms.map(function (c) { return [c.id, c.name]; })), 'opt')); }
      function toggle(label, key, ico) {
        var b = h('button', { type: 'button', class: 'btn btn-sm ' + (p[key] ? 'btn-primary' : 'btn-secondary'), 'aria-pressed': p[key] ? 'true' : 'false', title: label, 'aria-label': label }, icon(ico), h('span', { class: 'bt', text: ' ' + label }));
        b.addEventListener('click', function () { p[key] = !p[key]; p.page = 1; ctx.dash.refreshWidget(ctx.item); });
        return b;
      }
      tools.appendChild(toggle('Problems', 'problems', 'triangle-exclamation'));
      tools.appendChild(toggle('Favourites', 'favorites', 'star'));
      tools.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-secondary', title: 'Choose columns', 'aria-label': 'Choose columns', on: { click: function () { ctx.dash.configure(ctx.item); } } }, icon('table-columns'), h('span', { class: 'bt', text: ' Columns' })));
      root.appendChild(tools);
      // table
      var cols = invColumns(ctx);
      var wrap = h('div', { class: 'inv-wrap', role: 'region', 'aria-label': 'Firewalls', tabindex: '0' });
      if (!d.rows.length) {
        wrap.appendChild(stateEl('', d.fleet_total ? 'No firewall matches these filters.' : 'No firewalls yet.', d.fleet_total ? 'filter' : 'network-wired'));
        if (!d.fleet_total) { wrap.appendChild(h('div', { class: 'dw-state' }, link('Add your first firewall', '/add_firewall_page.php'))); }
      } else {
        var table = h('table', { class: 'dt' });
        var thr = h('tr');
        cols.forEach(function (c) {
          var def = INV_COLS[c];
          var th = h('th', { scope: 'col', class: def.end ? 'end' : null, title: def.title || null });
          if (def.sort) {
            var active = d.sort === def.sort;
            if (active) { th.setAttribute('aria-sort', d.dir === 'desc' ? 'descending' : 'ascending'); }
            th.appendChild(h('button', { type: 'button', class: 'sort', on: { click: function () {
              p.dir = (p.sort === def.sort && p.dir !== 'desc') ? 'desc' : 'asc'; p.sort = def.sort; ctx.dash.refreshWidget(ctx.item);
            } } }, def.label, active ? icon(d.dir === 'desc' ? 'caret-down' : 'caret-up') : null));
          } else if (def.label) { th.textContent = def.label; } else { th.appendChild(h('span', { class: 'visually-hidden', text: 'Actions' })); }
          thr.appendChild(th);
        });
        table.appendChild(h('thead', null, thr));
        var tb = h('tbody');
        d.rows.forEach(function (r) {
          var tr = h('tr', { class: 'clickable' });
          tr.addEventListener('click', function (e) {
            if (e.target.closest('a,button,input,select')) { return; }
            window.location.href = '/firewall_details.php?id=' + encodeURIComponent(r.id);
          });
          st.cols = cols;
          cols.forEach(function (c) { var def = INV_COLS[c]; tr.appendChild(h('td', { class: def.end ? 'end' : null }, def.cell(r, ctx))); });
          tb.appendChild(tr);
        });
        table.appendChild(tb);
        wrap.appendChild(table);
      }
      root.appendChild(wrap);
      var sc = ctx.body.querySelector('.inv-wrap'), top = sc ? sc.scrollTop : 0;
      var hadFocus = st.focusSearch;
      swap(ctx, root);
      invFit(ctx, wrap, table || null, cols.slice());
      if (st.keepScroll !== false) { wrap.scrollTop = top; }
      if (hadFocus) { search.focus(); search.setSelectionRange(search.value.length, search.value.length); st.focusSearch = false; }
      var from = d.total ? (d.page - 1) * d.page_size + 1 : 0, to = Math.min(d.total, d.page * d.page_size);
      var foot = h('div', { class: 'dw-foot' }, h('span', { text: d.total ? from + '–' + to + ' of ' + d.total + (d.total !== d.fleet_total ? ' (filtered from ' + d.fleet_total + ')' : '') : '' }));
      if (d.pages > 1) {
        foot.appendChild(h('button', { type: 'button', class: 'dw-act', 'aria-label': 'Previous page', disabled: d.page <= 1 ? true : null, on: { click: function () { p.page = d.page - 1; ctx.dash.refreshWidget(ctx.item); } } }, icon('chevron-left')));
        foot.appendChild(h('span', { text: 'Page ' + d.page + ' of ' + d.pages }));
        foot.appendChild(h('button', { type: 'button', class: 'dw-act', 'aria-label': 'Next page', disabled: d.page >= d.pages ? true : null, on: { click: function () { p.page = d.page + 1; ctx.dash.refreshWidget(ctx.item); } } }, icon('chevron-right')));
      }
      foot.appendChild(link('View all firewalls', '/firewalls.php'));
      ctx.setFoot(foot);
    },
    resize: function (ctx) {
      var before = (ctx.state.lastCols || []).join(',');
      var now = invColumns(ctx).join(',');
      // Re-render on a new column set, or when columns were dropped to fit and the width changed (they may fit again,
      // or more may need to go).
      var moved = ctx.state.dropped !== undefined && Math.abs((ctx.width || 0) - (ctx.state.renderWidth || 0)) > 40;
      if ((before !== now || moved) && ctx.data) { ctx.state.lastCols = now.split(','); R.inventory.render(ctx); }
    },
    params: function (state) { return state.params || {}; }
  };

  // --- Recent activity ----------------------------------------------------------------------------------------------
  var ACT_CATS = [['all', 'All events'], ['availability', 'Availability'], ['incident', 'Incidents'], ['network', 'Gateways'], ['vpn', 'VPN'], ['backup', 'Backups'], ['update', 'Updates'],
                  ['change', 'Configuration'], ['security', 'Security'], ['deployment', 'Deployments']];
  R.activity = {
    render: function (ctx) {
      var d = ctx.data, cfg = ctx.item.config || {};
      var root = h('div');
      var tools = h('div', { class: 'act-tools' });
      var cat = h('select', { class: 'form-select', 'aria-label': 'Category' });
      ACT_CATS.forEach(function (c) { var o = h('option', { value: c[0], text: c[1] }); if ((cfg.category || 'all') === c[0]) { o.selected = true; } cat.appendChild(o); });
      cat.addEventListener('change', function () { ctx.dash.setConfig(ctx.item, { category: cat.value }); });
      var sev = h('select', { class: 'form-select', 'aria-label': 'Lowest severity' });
      [['info', 'All severities'], ['warning', 'Warnings and up'], ['critical', 'Critical only']].forEach(function (c) { var o = h('option', { value: c[0], text: c[1] }); if ((cfg.severity || 'info') === c[0]) { o.selected = true; } sev.appendChild(o); });
      sev.addEventListener('change', function () { ctx.dash.setConfig(ctx.item, { severity: sev.value }); });
      tools.appendChild(cat);
      tools.appendChild(sev);
      // In the header when there is room, so the body is all events; above them in a narrow widget.
      if ((ctx.width || 0) >= 460 && ctx.setHeadTools) { ctx.setHeadTools(tools); } else { if (ctx.setHeadTools) { ctx.setHeadTools(null); } root.appendChild(tools); }
      if (!d.rows.length) {
        root.appendChild(stateEl('', 'No events in this period.', 'clock'));
      } else {
        d.rows.forEach(function (e) {
          var txt = h('span', { class: 'txt' });
          var who = [e.customer, e.firewall].filter(Boolean).join(' / ');
          if (who) { txt.appendChild(h('span', { class: 'who', text: who })); }
          txt.appendChild(link(e.text, e.href, null, e.text));
          root.appendChild(h('div', { class: 'act-row' }, h('span', { class: 'ic ' + e.severity, title: e.severity }, icon(e.icon || 'circle')), txt, timeEl(e.at)));
        });
      }
      keepScroll(ctx, null, function () { swap(ctx, root); });
      ctx.setFoot(d.all_href ? h('div', { class: 'dw-foot' }, h('span', { text: 'Operational events; user actions are in the audit log' }), link('Audit log', d.all_href)) : null);
    },
    resize: function (ctx) { var wide = (ctx.width || 0) >= 460; if (wide !== ctx.state.wideTools) { ctx.state.wideTools = wide; R.activity.render(ctx); } }
  };

  // --- Security overview --------------------------------------------------------------------------------------------
  R.security = {
    render: function (ctx) {
      var root = h('div');   // links, not list items: role="listitem" is not allowed on <a> (axe aria-allowed-role)
      ctx.data.rows.forEach(function (r) {
        var row = safeHref(r.href) ? h('a', { class: 'sec-row', href: r.href, title: r.tip || null }) : h('div', { class: 'sec-row' });
        row.appendChild(h('span', { class: 'lbl', text: r.label }));
        if (r.unavailable) {
          row.appendChild(h('span'));
          row.appendChild(h('span', { class: 'val text-muted' }, tip('Not measured', r.tip)));
        } else {
          if (r.total !== null && r.total !== undefined) {
            var pct = r.total ? Math.round(100 * r.value / r.total) : 0;
            row.appendChild(h('span', { class: 'bar', 'aria-hidden': 'true' }, h('span', { class: toneOf(r.tone), style: { width: pct + '%' } })));
            row.appendChild(h('span', { class: 'val' }, h('span', { class: 'tone-text-' + toneOf(r.tone), text: r.value + '/' + r.total })));
          } else {
            row.appendChild(h('span', { class: 'text-muted small text-truncate', text: r.meta || '' }));
            row.appendChild(h('span', { class: 'val tone-text-' + toneOf(r.tone), text: String(r.value) }));
          }
        }
        root.appendChild(row);
      });
      keepScroll(ctx, null, function () { swap(ctx, root); });
      ctx.setFoot(h('div', { class: 'dw-foot' }, h('span', { text: ctx.data.total + ' firewall' + (ctx.data.total === 1 ? '' : 's') }), link('Security Center', '/security_center.php')));
    }
  };

  // --- Fleet status -------------------------------------------------------------------------------------------------
  var FLEET = [['online', 'Online'], ['stale', 'Stale'], ['offline', 'Offline'], ['unknown', 'Never seen']];
  R.fleet = {
    render: function (ctx) {
      var d = ctx.data, style = (ctx.item.config && ctx.item.config.style) || 'bar';
      var total = d.total || 0;
      var pct = function (n) { return total ? Math.round(100 * n / total) : 0; };
      var go = function (k) { ctx.dash.filterInventory(k); };
      var root = h('div', { class: 'fleet' });
      if (!total) { swap(ctx, stateEl('', 'No firewalls in view.', 'network-wired')); return; }
      var rows = FLEET.filter(function (f) { return f[0] !== 'unknown' || d.unknown; });
      if (style === 'numbers') {
        var nums = h('div', { class: 'fleet-numbers' });
        rows.forEach(function (f) { nums.appendChild(h('button', { type: 'button', on: { click: function () { go(f[0]); } } }, h('span', { class: 'n tone-text-' + ({ online: 'success', stale: 'warning', offline: 'danger', unknown: 'neutral' }[f[0]]), text: String(d[f[0]]) }), h('span', { class: 'fl', text: f[1] + ' · ' + pct(d[f[0]]) + '%' }))); });
        root.appendChild(nums);
      } else if (style === 'donut' && !window.Chart) {
        // Chart.js is only loaded when someone picks the donut style.
        swap(ctx, stateEl('', 'Loading chart…', 'spinner'));
        loadScript('/assets/vendor/chartjs-4.5.1/chart.umd.min.js', function () { if (window.Chart) { R.fleet.render(ctx); } });
        return;
      } else if (style === 'donut') {
        var box = h('div', { class: 'fleet-donut' });
        var cv = h('canvas', { role: 'img', 'aria-label': rows.map(function (f) { return d[f[0]] + ' ' + f[1].toLowerCase(); }).join(', ') });
        box.appendChild(h('div', { style: { width: '45%', height: '100%', position: 'relative' } }, cv));
        var legend = h('div', { class: 'fleet-rows', style: { 'grid-template-columns': '1fr' } });
        rows.forEach(function (f) { legend.appendChild(fleetRow(f, d, pct, go)); });
        box.appendChild(legend);
        root.appendChild(box);
        swap(ctx, root);
        var tok = function (n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); };
        if (ctx.state.chart) { ctx.state.chart.destroy(); }
        ctx.state.chart = new window.Chart(cv, { type: 'doughnut', data: { labels: rows.map(function (f) { return f[1]; }), datasets: [{ data: rows.map(function (f) { return d[f[0]]; }),
          backgroundColor: rows.map(function (f) { return tok('--cs-color-status-' + ({ online: 'success', stale: 'warning', offline: 'danger', unknown: 'neutral' }[f[0]]) + '-graphic'); }),
          borderColor: tok('--cs-color-bg-surface'), borderWidth: 2 }] },
          options: { responsive: true, maintainAspectRatio: false, cutout: '62%', animation: false, plugins: { legend: { display: false } } } });
        return;
      } else if (style === 'bars') {
        var ul = h('ul', { class: 'bars', style: { padding: '0' } });
        rows.forEach(function (f) { ul.appendChild(h('li', null, h('button', { type: 'button', class: 'lbl text-start border-0 bg-transparent p-0', on: { click: function () { go(f[0]); } }, text: f[1] }),
          h('span', { class: 'bar', 'aria-hidden': 'true' }, h('span', { class: { online: 'success', stale: 'warning', offline: 'danger', unknown: 'neutral' }[f[0]], style: { width: pct(d[f[0]]) + '%' } })), h('span', { class: 'val', text: d[f[0]] + ' · ' + pct(d[f[0]]) + '%' }))); });
        root.appendChild(ul);
      } else {
        var bar = h('div', { class: 'fleet-bar', role: 'img', 'aria-label': rows.map(function (f) { return d[f[0]] + ' ' + f[1].toLowerCase(); }).join(', ') });
        rows.forEach(function (f) { if (d[f[0]]) { bar.appendChild(h('span', { class: f[0], style: { width: (100 * d[f[0]] / total) + '%' }, title: f[1] + ': ' + d[f[0]] })); } });
        root.appendChild(bar);
        var list = h('div', { class: 'fleet-rows' });
        rows.forEach(function (f) { list.appendChild(fleetRow(f, d, pct, go)); });
        root.appendChild(list);
        // With room to spare, add one bar per state under the summary instead of leaving the panel empty.
        if (ctx.height > 150) {
          var more = h('ul', { class: 'bars', style: { padding: '8px 0 0' } });
          rows.forEach(function (f) { more.appendChild(h('li', null, h('span', { class: 'lbl', text: f[1] }),
            h('span', { class: 'bar', 'aria-hidden': 'true' }, h('span', { class: { online: 'success', stale: 'warning', offline: 'danger', unknown: 'neutral' }[f[0]], style: { width: pct(d[f[0]]) + '%' } })),
            h('span', { class: 'val', text: String(d[f[0]]) }))); });
          root.appendChild(more);
        }
      }
      if (d.maintenance) { root.appendChild(h('div', { class: 'small text-muted mt-1' }, h('span', { class: 'dot info', 'aria-hidden': 'true' }), ' ' + d.maintenance + ' in a maintenance window')); }
      if (ctx.state.chart) { ctx.state.chart.destroy(); ctx.state.chart = null; }
      swap(ctx, root);
    },
    resize: function (ctx) { var tall = ctx.height > 150; if (tall !== ctx.state.tall) { ctx.state.tall = tall; R.fleet.render(ctx); } },
    destroy: function (ctx) { if (ctx.state.chart) { ctx.state.chart.destroy(); ctx.state.chart = null; } }
  };
  function fleetRow(f, d, pct, go) {
    return h('button', { type: 'button', title: 'Show ' + f[1].toLowerCase() + ' firewalls', on: { click: function () { go(f[0]); } } },
      h('span', { class: 'dot ' + f[0], 'aria-hidden': 'true' }), h('span', { class: 'fl', text: f[1] }), h('span', { class: 'n', text: String(d[f[0]]) }), h('span', { class: 'pct', text: pct(d[f[0]]) + '%' }));
  }

  // --- generic renderers --------------------------------------------------------------------------------------------
  R.list = {
    render: function (ctx) {
      var d = ctx.data;
      if (!d.rows || !d.rows.length) { swap(ctx, stateEl('', d.empty || 'Nothing to show.', 'circle-check')); return; }
      var ul = h('ul', { class: 'lst' });
      d.rows.forEach(function (r) {
        ul.appendChild(h('li', null, r.label ? h('span', { class: 'sev ' + ({ danger: 'critical', warning: 'warning', info: 'info', success: 'info', neutral: 'info' }[toneOf(r.tone)]), text: r.label }) : null,
          link(r.text, r.href, 'txt', r.text), r.meta ? h('span', { class: 'meta', text: r.meta }) : null));
      });
      keepScroll(ctx, null, function () { swap(ctx, ul); });
    }
  };
  R.bars = {
    render: function (ctx) {
      var d = ctx.data;
      if (!d.rows || !d.rows.length) { swap(ctx, stateEl('', d.empty || 'Nothing to show.', 'chart-simple')); return; }
      var ul = h('ul', { class: 'bars' });
      d.rows.forEach(function (r) {
        var w = r.max ? Math.max(0, Math.min(100, 100 * r.value / r.max)) : 0;
        ul.appendChild(h('li', null, link(r.label, r.href, 'lbl', r.label), h('span', { class: 'bar', 'aria-hidden': 'true' }, h('span', { class: toneOf(r.tone), style: { width: w + '%' } })), h('span', { class: 'val', text: r.display })));
      });
      var root = h('div', null, ul, d.note ? h('div', { class: 'small text-muted px-3 pb-2', text: d.note }) : null);
      keepScroll(ctx, null, function () { swap(ctx, root); });
    }
  };
  R.table = {
    render: function (ctx) {
      var d = ctx.data;
      if (!d.rows || !d.rows.length) { swap(ctx, stateEl('', d.empty || 'Nothing to show.', 'circle-check')); return; }
      var t = h('table', { class: 'dt' });
      var tr = h('tr');
      d.columns.forEach(function (c) { tr.appendChild(h('th', { scope: 'col', class: c.align === 'end' ? 'end' : null, text: c.label })); });
      t.appendChild(h('thead', null, tr));
      var tb = h('tbody');
      d.rows.forEach(function (r) {
        var row = h('tr');
        d.columns.forEach(function (c) {
          var cell = (r.cells || {})[c.key] || { text: '' };
          var inner = cell.href ? link(cell.text, cell.href) : h('span', { text: cell.text });
          if (cell.tone && !cell.href) { inner.className = 'tone-text-' + toneOf(cell.tone); }
          row.appendChild(h('td', { class: c.align === 'end' ? 'end num' : null, title: cell.text && cell.text.length > 30 ? cell.text : null }, inner));
        });
        tb.appendChild(row);
      });
      t.appendChild(tb);
      keepScroll(ctx, null, function () { swap(ctx, t); });
      ctx.setFoot(d.total && d.total > d.rows.length ? h('div', { class: 'dw-foot' }, h('span', { text: 'Showing ' + d.rows.length + ' of ' + d.total })) : null);
    }
  };
  R.stat = {
    render: function (ctx) {
      var d = ctx.data;
      var root = h(safeHref(d.href) ? 'a' : 'div', { class: 'stat text-reset text-decoration-none', href: d.href || null },
        h('span', { class: 'big tone-text-' + toneOf(d.tone), text: d.display !== undefined ? d.display : String(d.value) }), h('span', { class: 'lbl', text: d.label || '' }), d.meta ? h('span', { class: 'meta', text: d.meta }) : null);
      swap(ctx, root);
    }
  };
  R.kv = {
    render: function (ctx) {
      var d = ctx.data;
      if (!d.rows || !d.rows.length) { swap(ctx, stateEl('', d.empty || 'Nothing to show.', 'circle-info')); return; }
      var dl = h('dl', { class: 'kv' });
      d.rows.forEach(function (r) {
        var val = r.unavailable ? tip('Unavailable', r.tip || '') : (r.href ? link(r.value, r.href) : h('span', { text: r.value }));
        if (r.tone && !r.unavailable) { val.classList.add('tone-text-' + toneOf(r.tone)); }
        dl.appendChild(h('div', null, h('dt', { text: r.label, title: r.tip || null }), h('dd', null, val)));
      });
      swap(ctx, dl);
    }
  };
  R.timeline = {
    render: function (ctx) {
      var d = ctx.data;
      var max = Math.max.apply(null, d.days.map(function (x) { return x.value; }).concat([1]));
      var tl = h('div', { class: 'tl', role: 'img', 'aria-label': d.total + ' ' + (d.unit || 'events') + ' in ' + d.days.length + ' days' });
      d.days.forEach(function (x) { tl.appendChild(h('span', { class: x.value ? '' : 'zero', style: { height: Math.max(2, 100 * x.value / max) + '%' }, title: x.date + ': ' + x.value })); });
      swap(ctx, h('div', { class: 'h-100' }, tl, h('div', { class: 'tl-foot' }, h('span', { text: d.days.length ? d.days[0].date : '' }), h('span', { text: d.total + ' ' + (d.unit || 'events') }), h('span', { text: 'today' }))));
    }
  };
  R.unavailable = {
    render: function (ctx) {
      swap(ctx, h('div', { class: 'dw-state' }, icon('circle-info'), h('span', null, h('strong', { text: 'Not measured. ' }), ctx.data.needs || 'This data is not collected yet.')));
    }
  };
})();
