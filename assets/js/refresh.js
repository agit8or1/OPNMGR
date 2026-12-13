/**
 * Background-tab aware timers (3.94.0).
 *
 *   var id = opnmgrEvery(fn, ms);   // like setInterval(fn, ms); stop it with clearInterval(id)
 *
 * While the tab is hidden, ticks are skipped instead of reloading pages or polling the server; when the tab becomes
 * visible again, fn runs once at once if a tick was skipped. A dashboard left open in a background tab used to reload
 * itself all day, and the admin queue, logs and tunnel views polled every few seconds whether anyone looked or not.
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
})();
