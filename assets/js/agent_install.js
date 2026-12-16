/*
 * Agent install commands with an enrollment key (Add Firewall, a pending firewall's page).
 *
 * The page renders each command inside <div data-install-fetch="..." data-install-env='[...]'> (inc/agent_install_ui.php) from
 * agent_install_command() / pfsense_install_command(), which already carry the manager URL and the
 * pinned SHA-256. This adds the key: base64 characters only, single-quoted, so nothing in a key can
 * reach the firewall's shell as syntax.
 */
(function () {
    'use strict';

    function sanitiseKey(key) {
        return String(key || '').replace(/[^A-Za-z0-9+/=]/g, '');
    }

    /** Fill every [data-install-fetch] element under root with its command for this key. */
    function fillInstallCommands(root, key) {
        var clean = sanitiseKey(key);
        (root || document).querySelectorAll('[data-install-fetch]').forEach(function (el) {
            var env;
            try { env = JSON.parse(el.getAttribute('data-install-env') || '[]'); } catch (e) { env = []; }
            var target = el.tagName === 'CODE' ? el : el.querySelector('code');
            if (!target) { return; }
            target.textContent = el.getAttribute('data-install-fetch') + ' | env ' + env.join(' ')
                + " OPNMGR_ENROLL_KEY='" + clean + "' sh";
        });
    }

    /** Ask for a fresh single-use key for an existing firewall (firewall.enroll, CSRF, customer scope: server side). */
    function requestEnrollmentKey(firewallId, csrf) {
        return fetch('/api/enrollment_key.php', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf},
            body: JSON.stringify({firewall_id: firewallId, csrf: csrf})
        }).then(function (r) {
            return r.json().catch(function () { return {}; }).then(function (data) {
                if (!r.ok || !data.success) {
                    throw new Error(data.message || ('HTTP ' + r.status));
                }
                return data;
            });
        });
    }

    /** Copy the text of the element just before the button. */
    function copyInstallCmd(btn) {
        var text = btn.previousElementSibling ? btn.previousElementSibling.textContent : '';
        if (navigator.clipboard) {
            navigator.clipboard.writeText(text).catch(function () {});
        }
        var html = btn.innerHTML;
        btn.innerHTML = '<i class="fas fa-check me-1" aria-hidden="true"></i>Copied!';
        setTimeout(function () { btn.innerHTML = html; }, 2000);
    }

    /**
     * The pending-firewall button: <button data-enroll-firewall="ID" data-csrf="..." data-target="containerId">.
     * Shows the key and the commands in the target container.
     */
    function generateForFirewall(btn) {
        var box = document.getElementById(btn.getAttribute('data-target'));
        var status = box.querySelector('[data-install-status]');
        btn.disabled = true;
        requestEnrollmentKey(parseInt(btn.getAttribute('data-enroll-firewall'), 10), btn.getAttribute('data-csrf'))
            .then(function (data) {
                fillInstallCommands(box, data.enrollment_key);
                var exp = box.querySelector('[data-install-expires]');
                if (exp) { exp.textContent = new Date(String(data.expires_at).replace(' ', 'T')).toLocaleString(); }
                box.classList.remove('d-none');
                if (status) { status.textContent = 'A new single-use key was issued. It expires in 24 hours.'; }
            })
            .catch(function (e) {
                box.classList.remove('d-none');
                if (status) { status.textContent = 'Could not issue a key: ' + e.message; }
            })
            .finally(function () { btn.disabled = false; });
    }

    window.opnmgrAgentInstall = {
        sanitiseKey: sanitiseKey,
        fillInstallCommands: fillInstallCommands,
        requestEnrollmentKey: requestEnrollmentKey,
        generateForFirewall: generateForFirewall
    };
    window.copyInstallCmd = copyInstallCmd;

    // Copy buttons are marked data-copy-install (inc/agent_install_ui.php): no inline handler under the strict CSP.
    document.addEventListener('click', function (e) {
        var btn = e.target && e.target.closest ? e.target.closest('[data-copy-install]') : null;
        if (btn) { copyInstallCmd(btn); }
    });
}());
