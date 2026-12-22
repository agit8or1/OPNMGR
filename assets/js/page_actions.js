/*
 * Declarative page behaviours that used to be inline event handlers (onchange=, onclick=). Pages on the strict
 * Content-Security-Policy (inc/csp.php) cannot run inline handlers, so they mark the element instead:
 *
 *   data-autosubmit                 a select or input that submits its form when changed
 *   data-print                      a button that opens the print dialog
 *   data-copy-type-to="field"       a select whose chosen option's data-type is copied into the form field named "field"
 *   data-navigate-param="name"      a select that reloads the page with ?name=<value>
 *   data-select-all                 a checkbox that ticks or clears every [data-select-row] checkbox in its form
 *   data-bulk-action                a select whose value is copied to the [data-row-action] select of every ticked row
 *                                   (rows that do not offer that action keep theirs)
 */
(function () {
  'use strict';
  document.addEventListener('change', function (e) {
    var el = e.target;
    if (!el || !el.matches) { return; }
    if (el.matches('[data-autosubmit]') && el.form) {
      el.form.submit();
      return;
    }
    if (el.matches('[data-copy-type-to]') && el.form) {
      var opt = el.selectedOptions && el.selectedOptions[0];
      var target = el.form.elements[el.getAttribute('data-copy-type-to')];
      if (opt && target) { target.value = opt.dataset.type || ''; }
      return;
    }
    if (el.matches('[data-select-all]') && el.form) {
      el.form.querySelectorAll('[data-select-row]').forEach(function (cb) { cb.checked = el.checked; });
      return;
    }
    if (el.matches('[data-bulk-action]') && el.form && el.value) {
      el.form.querySelectorAll('[data-select-row]:checked').forEach(function (cb) {
        var row = cb.closest('tr');
        var sel = row && row.querySelector('[data-row-action]');
        if (sel && sel.querySelector('option[value="' + el.value + '"]')) { sel.value = el.value; }
      });
      el.value = '';
      return;
    }
    if (el.matches('[data-navigate-param]')) {
      var url = new URL(window.location.href);
      url.search = '';
      url.searchParams.set(el.getAttribute('data-navigate-param'), el.value);
      window.location.href = url.pathname + url.search;
    }
  });
  document.addEventListener('click', function (e) {
    if (e.target && e.target.closest && e.target.closest('[data-print]')) {
      window.print();
    }
  });
})();
