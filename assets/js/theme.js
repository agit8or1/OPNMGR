/**
 * OPNManager theme and density (3.91.0, MSPZero design system).
 *
 * Choices: light, dark, system (default; follows the OS and its changes). Stored in localStorage "opnmgr-theme";
 * older stored values "dark" / "light" stay valid. The initial state is applied before the first paint by the
 * inline script in inc/head_assets.php; this file handles changes.
 *
 *   window.opnmgrTheme.get()          -> 'light' | 'dark' | 'system'
 *   window.opnmgrTheme.resolved()     -> 'light' | 'dark'
 *   window.opnmgrTheme.set('system')
 *   window.opnmgrDensity.set('comfortable' | 'compact')
 *   window.toggleTheme()              (kept for older pages: flips light/dark)
 *   window.opnmgrToken('color-chart-1') -> the current value of --cs-color-chart-1 (scripts read colours from the
 *                                        tokens instead of writing hex; re-read on "themechange")
 *
 * A "themechange" event (detail.theme = resolved, detail.choice = stored) fires on every change, including OS changes
 * while on System, so charts can recolour.
 */
(function () {
  'use strict';

  var KEY = 'opnmgr-theme';
  var DENSITY_KEY = 'opnmgr-density';
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function stored() {
    var v = 'system';
    try { v = localStorage.getItem(KEY) || 'system'; } catch (e) {}
    return (v === 'light' || v === 'dark') ? v : 'system';
  }

  function resolve(choice) {
    if (choice === 'light' || choice === 'dark') { return choice; }
    return mq && mq.matches ? 'dark' : 'light';
  }

  function apply(choice) {
    var d = document.documentElement;
    var r = resolve(choice);
    d.setAttribute('data-cs-theme', choice);
    d.setAttribute('data-theme', r);
    d.setAttribute('data-bs-theme', r);
    syncControls(choice);
    document.dispatchEvent(new CustomEvent('themechange', { detail: { theme: r, choice: choice } }));
  }

  function syncControls(choice) {
    var items = document.querySelectorAll('[data-theme-choice]');
    for (var i = 0; i < items.length; i++) {
      var on = items[i].getAttribute('data-theme-choice') === choice;
      items[i].setAttribute('aria-checked', on ? 'true' : 'false');
      items[i].classList.toggle('active', on);
    }
    var lbl = document.getElementById('theme-current-label');
    if (lbl) { lbl.textContent = { light: 'Light', dark: 'Dark', system: 'System' }[choice]; }
    var icon = document.getElementById('theme-current-icon');
    if (icon) { icon.className = 'fas ' + ({ light: 'fa-sun', dark: 'fa-moon', system: 'fa-circle-half-stroke' }[choice]); }
  }

  window.opnmgrTheme = {
    get: stored,
    resolved: function () { return resolve(stored()); },
    set: function (choice) {
      if (choice !== 'light' && choice !== 'dark') { choice = 'system'; }
      try { localStorage.setItem(KEY, choice); } catch (e) {}
      apply(choice);
    }
  };

  window.opnmgrToken = function (name, fallback) {
    var n = String(name).replace(/^--(cs-)?/, '');
    var v = getComputedStyle(document.documentElement).getPropertyValue('--cs-' + n).trim();
    return v || (fallback === undefined ? '' : fallback);
  };

  window.toggleTheme = function () {
    window.opnmgrTheme.set(resolve(stored()) === 'dark' ? 'light' : 'dark');
  };

  window.opnmgrDensity = {
    get: function () {
      try { return localStorage.getItem(DENSITY_KEY) === 'comfortable' ? 'comfortable' : 'compact'; } catch (e) { return 'compact'; }
    },
    set: function (v) {
      v = v === 'comfortable' ? 'comfortable' : 'compact';
      try { localStorage.setItem(DENSITY_KEY, v); } catch (e) {}
      document.documentElement.setAttribute('data-density', v);
      var items = document.querySelectorAll('[data-density-choice]');
      for (var i = 0; i < items.length; i++) {
        var on = items[i].getAttribute('data-density-choice') === v;
        items[i].setAttribute('aria-checked', on ? 'true' : 'false');
        items[i].classList.toggle('active', on);
      }
    }
  };

  if (mq) {
    var onChange = function () { if (stored() === 'system') { apply('system'); } };
    if (mq.addEventListener) { mq.addEventListener('change', onChange); } else if (mq.addListener) { mq.addListener(onChange); }
  }

  document.addEventListener('DOMContentLoaded', function () {
    syncControls(stored());
    window.opnmgrDensity.set(window.opnmgrDensity.get());
    document.addEventListener('click', function (e) {
      var t = e.target.closest ? e.target.closest('[data-theme-choice]') : null;
      if (t) { e.preventDefault(); window.opnmgrTheme.set(t.getAttribute('data-theme-choice')); return; }
      var dn = e.target.closest ? e.target.closest('[data-density-choice]') : null;
      if (dn) { e.preventDefault(); window.opnmgrDensity.set(dn.getAttribute('data-density-choice')); }
    });
  });
})();
