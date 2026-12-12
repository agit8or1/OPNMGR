/**
 * One confirmation dialog for the whole console (3.92.0, MSPZero design system), replacing window.confirm.
 *
 *   if (!(await opnmgrConfirm('Delete this backup?'))) return;
 *   opnmgrConfirm({ title: 'Reboot firewall', message: '...', confirmLabel: 'Reboot', destructive: true })
 *
 * Declarative, for forms, links and buttons (no script needed on the page):
 *   <form data-confirm="Delete this site?" data-confirm-danger> ...      (asked on submit, keeps the clicked button)
 *   <a href="..." data-confirm="...">  <button data-confirm="...">        (asked on click)
 *   optional data-confirm-title, data-confirm-label
 *
 * Escape, Cancel and clicking outside all answer no. Focus moves into the dialog and returns to the element that
 * asked. The message keeps its line breaks. Destructive questions get a danger button; a question is treated as
 * destructive when it says so (data-confirm-danger / destructive: true) or when its wording names a destructive act.
 */
(function () {
  'use strict';

  var DESTRUCTIVE = /\b(delete|remove|reset|reboot|restore|overwrite|kill|purge|clear|uninstall|unban|revoke|regenerate|wipe|disable|cancel)\b/i;
  var modalEl = null;
  var pending = null;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined) { e.textContent = text; }
    return e;
  }

  function build() {
    if (modalEl) { return modalEl; }
    modalEl = el('div', 'modal fade');
    modalEl.id = 'opnmgr-confirm';
    modalEl.tabIndex = -1;
    modalEl.setAttribute('aria-labelledby', 'opnmgr-confirm-title');
    modalEl.setAttribute('aria-describedby', 'opnmgr-confirm-message');
    modalEl.innerHTML =
      '<div class="modal-dialog modal-dialog-centered"><div class="modal-content">' +
      '<div class="modal-header"><h2 class="modal-title" id="opnmgr-confirm-title"></h2>' +
      '<button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Cancel"></button></div>' +
      '<div class="modal-body"><p id="opnmgr-confirm-message" class="mb-0" style="white-space: pre-line"></p></div>' +
      '<div class="modal-footer"><button type="button" class="btn btn-secondary" data-bs-dismiss="modal" data-role="cancel">Cancel</button>' +
      '<button type="button" class="btn" data-role="ok"></button></div></div></div>';
    document.body.appendChild(modalEl);
    modalEl.querySelector('[data-role="ok"]').addEventListener('click', function () {
      if (pending) { pending.answer = true; }
      window.bootstrap.Modal.getOrCreateInstance(modalEl).hide();
    });
    modalEl.addEventListener('hidden.bs.modal', function () {
      var p = pending;
      pending = null;
      if (!p) { return; }
      if (p.returnFocus && document.contains(p.returnFocus)) { p.returnFocus.focus(); }
      p.resolve(!!p.answer);
    });
    modalEl.addEventListener('shown.bs.modal', function () {
      var p = pending;
      // Destructive questions start on Cancel, so Enter does not destroy anything by accident.
      modalEl.querySelector(p && p.destructive ? '[data-role="cancel"]' : '[data-role="ok"]').focus();
    });
    return modalEl;
  }

  function firstLine(s) {
    var t = String(s).split('\n')[0].replace(/^[^\w]+/, '').trim();
    return t.length > 80 ? t.slice(0, 77) + '...' : t;
  }

  window.opnmgrConfirm = function (opts) {
    if (typeof opts === 'string') { opts = { message: opts }; }
    opts = opts || {};
    var message = String(opts.message || 'Are you sure?');
    var destructive = opts.destructive !== undefined ? !!opts.destructive : DESTRUCTIVE.test(message);
    if (!window.bootstrap || !window.bootstrap.Modal) {
      return Promise.resolve(window.confirm(message));   // Bootstrap missing: the browser dialog is still a confirmation
    }
    var m = build();
    var lines = message.split('\n');
    var title = opts.title || (lines.length > 1 ? firstLine(message) : (destructive ? 'Please confirm' : 'Confirm'));
    var body = opts.title || lines.length <= 1 ? message : lines.slice(1).join('\n').replace(/^\s*\n/, '');
    m.querySelector('#opnmgr-confirm-title').textContent = title;
    m.querySelector('#opnmgr-confirm-message').textContent = body;
    var ok = m.querySelector('[data-role="ok"]');
    ok.className = 'btn ' + (destructive ? 'btn-danger' : 'btn-primary');
    ok.textContent = opts.confirmLabel || (destructive ? 'Yes, continue' : 'Continue');
    return new Promise(function (resolve) {
      if (pending) { pending.resolve(false); }
      pending = { resolve: resolve, answer: false, destructive: destructive, returnFocus: document.activeElement };
      window.bootstrap.Modal.getOrCreateInstance(m, { backdrop: true, keyboard: true }).show();
    });
  };

  function ask(node) {
    return window.opnmgrConfirm({
      message: node.getAttribute('data-confirm'),
      title: node.getAttribute('data-confirm-title') || undefined,
      confirmLabel: node.getAttribute('data-confirm-label') || undefined,
      destructive: node.hasAttribute('data-confirm-danger') ? true : undefined
    });
  }

  // Forms: ask on submit, then submit again with the same submitter (its name/value still reach the server).
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!form.hasAttribute || !form.hasAttribute('data-confirm') || form.__opnmgrConfirmed) { return; }
    e.preventDefault();
    e.stopImmediatePropagation();
    var submitter = e.submitter || null;
    ask(form).then(function (yes) {
      if (!yes) { return; }
      form.__opnmgrConfirmed = true;
      if (form.requestSubmit) { form.requestSubmit(submitter && submitter.form === form ? submitter : undefined); } else { form.submit(); }
      form.__opnmgrConfirmed = false;
    });
  }, true);

  // Links and buttons (not submit buttons of a confirming form): ask on click.
  document.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('a[data-confirm], button[data-confirm], input[data-confirm]') : null;
    if (!t || t.__opnmgrConfirmed) { return; }
    e.preventDefault();
    e.stopImmediatePropagation();
    ask(t).then(function (yes) {
      if (!yes) { return; }
      t.__opnmgrConfirmed = true;
      t.click();
      t.__opnmgrConfirmed = false;
    });
  }, true);
})();
