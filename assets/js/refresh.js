/**
 * Background-tab aware timers (3.94.0).
 *
 *   var id = opnmgrEvery(fn, ms);   // like setInterval(fn, ms); stop it with clearInterval(id)
 *
 * While the tab is hidden, ticks are skipped instead of reloading pages or polling the server; when the tab becomes
 * visible again, fn runs once at once if a tick was skipped. A dashboard left open in a background tab used to reload
 * itself all day, and the admin queue, logs and tunnel views polled every few seconds whether anyone looked or not.
 *
 *   opnmgrAutoReload(ms, { label, when, before });  // reload every ms while something runs (a push, a block being applied)
 *     label   the note's text before "every N seconds" (default "This page updates itself")
 *     when    optional function: reload only when it returns true (otherwise wait for the next tick)
 *     before  optional function run just before reloading
 *
 * ui.accessibility: a page that reloads itself on a timer moved keyboard focus back to the top every few seconds and
 * could not be stopped (WCAG 2.2.2 Pause, Stop, Hide). opnmgrAutoReload says so on the page with a Pause updates
 * button (remembered for this tab and page), and puts focus back on the element that had it before the reload. The
 * note goes into the page's [data-autoreload-note] element when there is one, otherwise at the top of the main content.
 * The pause control is a toggle button (aria-pressed); the note's text says whether updates run.
 */
(function () {
  'use strict';
  window.opnmgrEvery = function (fn, ms) {
    var skippedAt = 0;
    var id = setInterval(function () {
      if (document.hidden) { skippedAt = Date.now(); return; }
      fn();
    }, ms);
    document.addEventListener('visibilitychange', function () {
      // Only when this timer skipped a tick recently: after clearInterval(id) no tick runs, so it stays quiet.
      if (!document.hidden && skippedAt && Date.now() - skippedAt < ms * 1.5) {
        skippedAt = 0;
        fn();
      }
    });
    return id;
  };

  var FOCUS_KEY = 'opnmgr-reload-focus';
  var PAUSE_KEY = 'opnmgr-reload-paused:' + window.location.pathname + window.location.search;
  function store(key, value) { try { if (value === null) { sessionStorage.removeItem(key); } else { sessionStorage.setItem(key, value); } } catch (e) {} }
  function read(key) { try { return sessionStorage.getItem(key); } catch (e) { return null; } }

  window.opnmgrAutoReload = function (ms, opts) {
    opts = opts || {};
    var paused = read(PAUSE_KEY) === '1';
    var note = document.createElement('p');
    note.className = 'small text-muted d-flex align-items-center gap-2 flex-wrap';
    var text = document.createElement('span');
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm btn-secondary';
    btn.id = 'opnmgrReloadPause';
    btn.textContent = 'Pause updates';
    var show = function () {
      btn.setAttribute('aria-pressed', paused ? 'true' : 'false');
      text.textContent = paused ? 'Updates are paused.' : (opts.label || 'This page updates itself') + ' every ' + Math.round(ms / 1000) + ' seconds.';
    };
    btn.addEventListener('click', function () { paused = !paused; store(PAUSE_KEY, paused ? '1' : null); show(); });
    note.appendChild(text);
    note.appendChild(btn);
    show();
    var host = document.querySelector('[data-autoreload-note]');
    var main = document.getElementById('main-content');
    if (host) { host.appendChild(note); } else if (main) { main.insertBefore(note, main.firstChild); } else { document.body.insertBefore(note, document.body.firstChild); }
    return window.opnmgrEvery(function () {
      if (paused || (opts.when && !opts.when())) { return; }
      if (opts.before) { opts.before(); }
      var a = document.activeElement;
      store(FOCUS_KEY, a && a.id && a !== document.body ? JSON.stringify({ page: window.location.pathname + window.location.search, id: a.id }) : null);
      window.location.reload();
    }, ms);
  };

  // After a timed reload, focus goes back to the element that had it (same page, same id).
  // Runs after the page's own DOMContentLoaded handlers, which may draw the element (or the Pause updates button).
  document.addEventListener('DOMContentLoaded', function () {
    setTimeout(function () {
      var saved = read(FOCUS_KEY);
      if (!saved) { return; }
      store(FOCUS_KEY, null);
      try {
        var s = JSON.parse(saved);
        var el = s && s.page === window.location.pathname + window.location.search ? document.getElementById(s.id) : null;
        if (el) { el.focus(); }
      } catch (e) {}
    }, 0);
  });
})();
