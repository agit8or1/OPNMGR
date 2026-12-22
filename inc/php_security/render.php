<?php
/**
 * The PHP Security section of the System Updates page (roadmap security.php_runtime): the stored result of
 * scripts/php_security_check.php, the last remediation, and what to do. Every value is escaped; nothing here runs a
 * command.
 */

require_once __DIR__ . '/store.php';

if (!function_exists('phpsec_render_section')) {
    function phpsec_render_section(?array $r, ?string $advisoryError = null): string
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $status = (string)($r['status'] ?? 'gray');
        [$tone, $label, $icon] = phpsec_status_meta($status);
        $when = $r ? date('Y-m-d H:i', (int)$r['checked_at']) . ' (' . $h($r['trigger'] ?? 'check') . ')' : 'never';
        $out = '<section class="update-card mb-4 phpsec" id="php-security" aria-labelledby="phpsec-title">'
             . '<div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">'
             . '<h2 class="h5 mb-0" id="phpsec-title"><i class="fas fa-shield-halved me-2" aria-hidden="true"></i>PHP security</h2>'
             . '<button type="button" class="btn btn-sm btn-outline-primary" id="phpsec-check"><i class="fas fa-rotate me-1" aria-hidden="true"></i>Check now</button></div>'
             . '<div class="phpsec-status phpsec-' . $h($status) . ' mb-3"><span class="status-badge tone-' . $h($tone) . '"><i class="fas ' . $h($icon) . ' me-1" aria-hidden="true"></i>'
             . $h($label) . '</span> <span class="ms-2">' . $h($r['summary'] ?? 'Not checked yet') . '</span>'
             . '<div class="small text-muted mt-1">Last check: ' . $when . ($r ? ' · baseline reviewed ' . $h($r['baseline_reviewed_at']) : '') . '</div></div>';
        if (!$r) {
            return $out . '<p class="text-muted mb-0">No check has run yet. Check now, or run <code>php scripts/php_security_check.php</code> on the server.</p></section>';
        }
        $out .= phpsec_render_runtime($r, $h) . phpsec_render_packages($r, $h) . phpsec_render_checks($r, $h)
              . phpsec_render_action($r, $h) . phpsec_render_advisories($r, $h, $advisoryError);
        return $out . '</section>';
    }

    function phpsec_render_runtime(array $r, callable $h): string
    {
        $os = trim(ucfirst((string)$r['os']['id']) . ' ' . $r['os']['version_id']);
        $restart = $r['restart_required'] ? implode(', ', $r['restart_required']) : 'none';
        $rem = $r['last_remediation'] ?? null;
        $remText = $rem ? $h($rem['result']) . ' · ' . date('Y-m-d H:i', (int)$rem['finished_at']) . ($rem['message'] !== '' ? ' · ' . $h($rem['message']) : '')
            . ($rem['restarted'] ? ' · restarted ' . $h(implode(', ', $rem['restarted'])) : '') : 'none recorded';
        return '<dl class="row small mb-3 phpsec-facts">'
             . '<dt class="col-sm-4 col-lg-3">Distribution</dt><dd class="col-sm-8 col-lg-9">' . $h($os ?: 'unknown') . ', PHP ' . $h($r['branch']) . '</dd>'
             . '<dt class="col-sm-4 col-lg-3">PHP CLI</dt><dd class="col-sm-8 col-lg-9">' . $h($r['cli']['version']) . ' · <code>' . $h($r['cli']['package']) . ' ' . $h($r['cli']['package_version'] ?: 'not installed') . '</code></dd>'
             . '<dt class="col-sm-4 col-lg-3">PHP-FPM</dt><dd class="col-sm-8 col-lg-9">' . $h(PHP_VERSION) . ' (this page) · <code>' . $h($r['fpm']['package']) . ' ' . $h($r['fpm']['package_version'] ?: 'not installed') . '</code></dd>'
             . '<dt class="col-sm-4 col-lg-3">Required revision</dt><dd class="col-sm-8 col-lg-9">' . $h($r['required'] ?? 'upstream minimum (no distribution entry)') . '</dd>'
             . '<dt class="col-sm-4 col-lg-3">Restart required</dt><dd class="col-sm-8 col-lg-9">' . $h($restart) . '</dd>'
             . '<dt class="col-sm-4 col-lg-3">Last remediation</dt><dd class="col-sm-8 col-lg-9">' . $remText . '</dd></dl>';
    }

    function phpsec_render_packages(array $r, callable $h): string
    {
        if (!$r['packages']) {
            return '';
        }
        $rows = '';
        foreach ($r['packages'] as $p) {
            $verdict = $p['meets'] === false ? ['danger', 'vulnerable'] : ($p['meets'] === true ? ['success', 'patched'] : ['neutral', 'unverified']);
            $avail = $p['candidate_newer'] ? $h($p['candidate']) . ($p['candidate_security'] ? ' <span class="status-badge tone-warning">security</span>' : '') : '—';
            $rows .= '<tr><td><code>' . $h($p['name']) . '</code></td><td><code>' . $h($p['installed']) . '</code>' . ($p['held'] ? ' <span class="status-badge tone-warning">held</span>' : '')
                   . '</td><td>' . $avail . '</td><td>' . $h($p['origin']) . '</td><td><span class="status-badge tone-' . $verdict[0] . '">' . $verdict[1] . '</span></td></tr>';
        }
        return '<div class="table-responsive mb-3"><table class="table table-sm align-middle mb-0"><caption class="visually-hidden">PHP packages</caption>'
             . '<thead><tr><th scope="col">Package</th><th scope="col">Installed</th><th scope="col">Available</th><th scope="col">Origin</th><th scope="col">Status</th></tr></thead>'
             . '<tbody>' . $rows . '</tbody></table></div>';
    }

    function phpsec_render_checks(array $r, callable $h): string
    {
        $order = ['red' => 0, 'yellow' => 1, 'gray' => 2, 'green' => 3];
        $checks = $r['checks'];
        usort($checks, fn($a, $b) => $order[$a['status']] <=> $order[$b['status']]);
        $li = '';
        foreach ($checks as $c) {
            $tone = phpsec_status_meta($c['status'])[0];
            $li .= '<li class="list-group-item d-flex gap-2"><span class="status-badge tone-' . $tone . ' align-self-start">' . $h($c['status']) . '</span><div>'
                 . $h($c['title']) . ($c['detail'] !== '' && $c['status'] !== 'green' ? '<div class="small text-muted">' . $h($c['detail']) . '</div>' : '') . '</div></li>';
        }
        return '<h3 class="h6">Checks</h3><ul class="list-group list-group-flush mb-3 phpsec-checks">' . $li . '</ul>';
    }

    function phpsec_render_action(array $r, callable $h): string
    {
        if (empty($r['remediation']['needed'])) {
            return $r['status'] === 'green' ? '' : '<p class="small text-muted">No package action is needed for the findings above; see each check.</p>';
        }
        return '<div class="alert alert-' . ($r['status'] === 'red' ? 'danger' : 'warning') . '" role="alert"><strong>Recommended action.</strong> Run on the server as an administrator:'
             . '<pre class="phpsec-cmd mb-2 mt-2"><code>' . $h($r['remediation']['command']) . '</code></pre>'
             . '<div class="small">Or by hand: <code>' . $h($r['remediation']['manual']) . '</code></div>'
             . '<div class="small mt-1">The web interface cannot install packages: by design the web server has no package or service rights. '
             . 'An OPNManager update that is blocked by this never stops you installing the fix.</div></div>';
    }

    function phpsec_render_advisories(array $r, callable $h, ?string $advisoryError): string
    {
        $out = '';
        foreach ($r['advisories'] as $a) {
            $links = implode(' · ', array_map(fn($u) => '<a href="' . $h($u) . '" target="_blank" rel="noopener noreferrer">' . $h(parse_url($u, PHP_URL_HOST) . (str_contains($u, 'USN') ? ' ' . basename($u) : '')) . '</a>', (array)$a['urls']));
            $out .= '<details class="mb-2"><summary>' . $h($a['title']) . ' (' . $h($a['published']) . ', ' . $h($a['severity']) . ')</summary>'
                  . '<p class="small mb-1 mt-2">' . $h($a['summary']) . '</p><p class="small mb-1">' . $links . '</p>'
                  . '<p class="small text-muted mb-0">' . $h(implode(', ', (array)$a['cves'])) . '</p></details>';
        }
        if ($advisoryError) {
            $out .= '<p class="small text-warning mb-0">' . $h($advisoryError) . '</p>';
        }
        return $out !== '' ? '<h3 class="h6">Advisories</h3>' . $out : '';
    }
}
