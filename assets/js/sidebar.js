/**
 * OPNManager navigation shell (3.91.0, MSPZero design system).
 *
 *  >= 1280px  sidebar 232px, collapsible to a 60px rail; the choice persists (localStorage "opnmgr-sidebar").
 *  768-1279   60px rail by default (an explicit "expanded" choice is honoured).
 *  < 768px    off-canvas drawer: a modal dialog named "Main menu", focus kept inside, Esc / backdrop close it and
 *             focus returns to the menu button.
 * Groups: buttons with aria-expanded. The group holding the current page always opens; others remember their state
 * (localStorage "opnmgr-nav-groups"). In the rail, a group button opens a flyout of its pages (click or Enter;
 * arrow keys move, Esc closes and returns focus). Nothing depends on hover.
 */
(function () {
  'use strict';

  var html = document.documentElement;
  var sidebar, toggle, backdrop;
  var GROUPS_KEY = 'opnmgr-nav-groups';
  var flyoutGroup = null;

  function width() { return window.innerWidth || html.clientWidth; }
  function isPhone() { return width() < 768; }
  function isRail() { return !isPhone() && html.getAttribute('data-sidebar') === 'collapsed'; }

  function store(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  function read(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }

  function applyLayout() {
    var pref = read('opnmgr-sidebar');
    if (isPhone()) {
      html.removeAttribute('data-sidebar');
    } else if (pref === 'collapsed' || (!pref && width() < 1280)) {
      html.setAttribute('data-sidebar', 'collapsed');
    } else {
      html.removeAttribute('data-sidebar');
    }
    syncToggle();
  }

  function syncToggle() {
    if (!toggle) { return; }
    if (isPhone()) {
      var open = html.getAttribute('data-drawer') === 'open';
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    } else {
      var expanded = !isRail();
      toggle.setAttribute('aria-expanded', expanded ? 'true' : 'false');
      toggle.setAttribute('aria-label', expanded ? 'Collapse navigation' : 'Expand navigation');
    }
  }

  // --- drawer (phones) ---------------------------------------------------------------------------------------
  function focusables() {
    return Array.prototype.filter.call(sidebar.querySelectorAll('a[href], button:not([disabled])'), function (el) {
      return el.offsetParent !== null;
    });
  }
  function openDrawer() {
    html.setAttribute('data-drawer', 'open');
    sidebar.setAttribute('role', 'dialog');
    sidebar.setAttribute('aria-modal', 'true');
    sidebar.setAttribute('aria-label', 'Main menu');
    backdrop.hidden = false;
    syncToggle();
    var f = focusables();
    if (f.length) { f[0].focus(); }
  }
  function closeDrawer(returnFocus) {
    html.removeAttribute('data-drawer');
    sidebar.removeAttribute('role');
    sidebar.removeAttribute('aria-modal');
    sidebar.setAttribute('aria-label', 'Main');
    backdrop.hidden = true;
    syncToggle();
    if (returnFocus && toggle) { toggle.focus(); }
  }

  // --- groups ------------------------------------------------------------------------------------------------
  function groupState() {
    try { return JSON.parse(read(GROUPS_KEY) || '{}') || {}; } catch (e) { return {}; }
  }
  function setGroup(g, open, persist) {
    var btn = g.querySelector('.nav-group-toggle');
    g.classList.toggle('is-open', open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (persist) {
      var st = groupState();
      st[g.getAttribute('data-group')] = open ? 1 : 0;
      store(GROUPS_KEY, JSON.stringify(st));
    }
  }

  // --- rail flyouts ------------------------------------------------------------------------------------------
  function closeFlyout(returnFocus) {
    if (!flyoutGroup) { return; }
    var btn = flyoutGroup.querySelector('.nav-group-toggle');
    flyoutGroup.classList.remove('flyout-open');
    btn.setAttribute('aria-expanded', 'false');
    if (returnFocus) { btn.focus(); }
    flyoutGroup = null;
  }
  function openFlyout(g) {
    closeFlyout(false);
    flyoutGroup = g;
    var btn = g.querySelector('.nav-group-toggle');
    var list = g.querySelector('.nav-items');
    var r = btn.getBoundingClientRect();
    list.style.top = Math.max(56, Math.min(r.top, window.innerHeight - list.scrollHeight - 8)) + 'px';
    g.classList.add('flyout-open');
    btn.setAttribute('aria-expanded', 'true');
    var first = list.querySelector('a');
    if (first) { first.focus(); }
  }

  // A wide table that scrolls inside its own frame must be reachable and named for keyboard and screen-reader users.
  function nameScrollRegions() {
    // A table wider than its container gets its own scrolling frame, at any width (never a page-wide scroll).
    Array.prototype.forEach.call(document.querySelectorAll('.app-content table'), function (t) {
      if (t.closest('.table-responsive') || !t.parentElement) { return; }
      if (t.scrollWidth > t.parentElement.clientWidth + 1 || t.getBoundingClientRect().right > document.documentElement.clientWidth + 1) {
        var wrap = document.createElement('div');
        wrap.className = 'table-responsive';
        t.parentElement.insertBefore(wrap, t);
        wrap.appendChild(t);
      }
    });
    var tables = document.querySelectorAll('.app-content table.table, .app-content .table-responsive');
    Array.prototype.forEach.call(tables, function (t) {
      var box = t;
      if (box.classList.contains('table') && box.closest('.table-responsive')) { return; }
      if (box.scrollWidth > box.clientWidth + 1) {
        if (!box.hasAttribute('tabindex')) { box.setAttribute('tabindex', '0'); }
        if (!box.hasAttribute('role')) { box.setAttribute('role', 'region'); }
        if (!box.hasAttribute('aria-label')) {
          var cap = box.querySelector('caption') || (box.closest('.card') && box.closest('.card').querySelector('.card-header, h2, h3, h5, h6'));
          box.setAttribute('aria-label', ((cap && cap.textContent.trim()) || 'Table') + ' (scrolls sideways)');
        }
      }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    nameScrollRegions();
    window.addEventListener('resize', function () { nameScrollRegions(); });
    sidebar = document.getElementById('sidebar');
    toggle = document.getElementById('nav-toggle');
    backdrop = document.getElementById('sidebar-backdrop');
    if (!sidebar) { return; }

    var st = groupState();
    Array.prototype.forEach.call(sidebar.querySelectorAll('.nav-group'), function (g) {
      var current = g.classList.contains('is-current');
      var remembered = st[g.getAttribute('data-group')];
      setGroup(g, current || remembered === 1, false);
    });

    applyLayout();

    toggle && toggle.addEventListener('click', function () {
      if (isPhone()) {
        html.getAttribute('data-drawer') === 'open' ? closeDrawer(true) : openDrawer();
        return;
      }
      closeFlyout(false);
      var collapse = !isRail();
      store('opnmgr-sidebar', collapse ? 'collapsed' : 'expanded');
      applyLayout();
    });
    backdrop && backdrop.addEventListener('click', function () { closeDrawer(true); });

    sidebar.addEventListener('click', function (e) {
      var btn = e.target.closest('.nav-group-toggle');
      if (!btn) { return; }
      var g = btn.closest('.nav-group');
      if (isRail()) {
        flyoutGroup === g ? closeFlyout(true) : openFlyout(g);
      } else {
        setGroup(g, !g.classList.contains('is-open'), true);
      }
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        if (flyoutGroup) { closeFlyout(true); return; }
        if (html.getAttribute('data-drawer') === 'open') { closeDrawer(true); return; }
      }
      if (flyoutGroup && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
        var links = Array.prototype.slice.call(flyoutGroup.querySelectorAll('.nav-items a'));
        var i = links.indexOf(document.activeElement);
        if (i !== -1) {
          e.preventDefault();
          links[(i + (e.key === 'ArrowDown' ? 1 : links.length - 1)) % links.length].focus();
        }
      }
      if (e.key === 'Tab' && html.getAttribute('data-drawer') === 'open') {
        var f = focusables();
        if (!f.length) { return; }
        if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
        else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
      }
    });
    document.addEventListener('click', function (e) {
      if (flyoutGroup && !flyoutGroup.contains(e.target)) { closeFlyout(false); }
    });

    var lastPhone = isPhone();
    window.addEventListener('resize', function () {
      if (isPhone() !== lastPhone) {
        lastPhone = isPhone();
        closeDrawer(false);
        closeFlyout(false);
      }
      applyLayout();
    });
  });
})();
