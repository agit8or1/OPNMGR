<?php
/**
 * PHP security checker, part 3: baseline, php.net release data, stored results, notification and audit
 * (roadmap security.php_runtime).
 *
 * Trust boundaries:
 *   - The baseline is a version-controlled file (config/php_security_baseline.json), validated on load.
 *   - php.net release data is fetched over verified TLS from one fixed URL per branch, size-limited, validated field by
 *     field (version pattern, tags, date) and stored as data. A failed or malformed fetch never replaces the
 *     last-known-good copy. Nothing fetched can name a package, a URL or a command.
 *   - Remediation results are read from a file the root-owned wrapper writes; they are displayed, never executed.
 */

require_once __DIR__ . '/facts.php';
require_once __DIR__ . '/evaluate.php';

if (!function_exists('phpsec_baseline')) {
    if (!defined('PHPSEC_BASELINE_FILE')) { define('PHPSEC_BASELINE_FILE', __DIR__ . '/../../config/php_security_baseline.json'); }
    if (!defined('PHPSEC_REMEDIATION_FILE')) { define('PHPSEC_REMEDIATION_FILE', '/var/lib/opnmgr/php-remediation.json'); }
    if (!defined('PHPSEC_WRAPPER')) { define('PHPSEC_WRAPPER', '/usr/local/sbin/opnmgr-php-remediate'); }
    if (!defined('PHPSEC_FEED_URL')) { define('PHPSEC_FEED_URL', 'https://www.php.net/releases/index.php?json&version='); }

    /** The baseline, validated. @throws RuntimeException when missing or malformed */
    function phpsec_baseline(?string $file = null): array
    {
        $raw = @file_get_contents($file ?? PHPSEC_BASELINE_FILE);
        $b = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($b) || ($b['schema'] ?? null) !== 1 || !is_array($b['upstream'] ?? null) || !is_array($b['distributions'] ?? null)) {
            throw new RuntimeException('The PHP security baseline is missing or malformed');
        }
        foreach ($b['upstream'] as $branch => $u) {
            if (!preg_match('/^\d+\.\d+$/', (string)$branch) || (($u['minimum'] ?? null) !== null && !preg_match('/^\d+\.\d+\.\d+$/', (string)$u['minimum']))) {
                throw new RuntimeException("The PHP security baseline has an invalid upstream entry for {$branch}");
            }
        }
        foreach ($b['distributions'] as $d) {
            foreach ((array)($d['releases'] ?? []) as $rel) {
                if (!preg_match('/^[0-9][A-Za-z0-9.+~:-]{0,80}$/', (string)($rel['minimum'] ?? '')) || !preg_match('/^\d+\.\d+$/', (string)($rel['php'] ?? ''))) {
                    throw new RuntimeException('The PHP security baseline has an invalid distribution entry');
                }
            }
        }
        if (isset($b['application_minimum']) && !preg_match('/^\d+\.\d+$/', (string)$b['application_minimum'])) {
            throw new RuntimeException('The PHP security baseline has an invalid application minimum');
        }
        return $b;
    }

    function phpsec_setting(string $name): ?string
    {
        try {
            $q = db()->prepare('SELECT value FROM settings WHERE name = ?');
            $q->execute([$name]);
            $v = $q->fetchColumn();
            return $v === false ? null : (string)$v;
        } catch (Throwable $e) {
            return null;
        }
    }

    function phpsec_setting_put(string $name, string $value): void
    {
        db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')->execute([$name, $value]);
    }

    /** The last stored result, or null. */
    function phpsec_last_result(): ?array
    {
        $r = json_decode((string)phpsec_setting('php_security_result'), true);
        return is_array($r) && isset($r['status'], $r['checks']) ? $r : null;
    }

    /** The cached php.net release data (last-known-good), or null. */
    function phpsec_advisory_cache(): ?array
    {
        $c = json_decode((string)phpsec_setting('php_security_advisory_cache'), true);
        return is_array($c) && isset($c['fetched_at'], $c['branches']) ? $c : null;
    }

    /** The last remediation record the wrapper wrote, validated as data. */
    function phpsec_remediation_record(?string $file = null): ?array
    {
        $raw = @file_get_contents($file ?? PHPSEC_REMEDIATION_FILE, false, null, 0, 65536);
        $r = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($r) || !isset($r['finished_at'], $r['result']) || !in_array($r['result'], ['ok', 'failed', 'nothing_to_do', 'refused', 'dry_run'], true)) {
            return null;
        }
        return ['finished_at' => (int)$r['finished_at'], 'result' => $r['result'], 'message' => mb_substr((string)($r['message'] ?? ''), 0, 500),
                'before' => mb_substr((string)($r['before'] ?? ''), 0, 64), 'after' => mb_substr((string)($r['after'] ?? ''), 0, 64),
                'restarted' => array_slice(array_map('strval', (array)($r['restarted'] ?? [])), 0, 8)];
    }

    /**
     * One branch's newest release from php.net, validated. $get(url): ?string returns the body (tests pass a stub).
     * @return array{version:string, tags:string[], date:string}|null
     */
    function phpsec_fetch_release(string $branch, callable $get): ?array
    {
        if (!preg_match('/^\d+\.\d+$/', $branch)) {
            return null;
        }
        $body = $get(PHPSEC_FEED_URL . $branch);
        if (!is_string($body) || strlen($body) > 262144) {
            return null;
        }
        $j = json_decode($body, true);
        $v = (string)($j['version'] ?? '');
        if (!is_array($j) || !preg_match('/^' . preg_quote($branch, '/') . '\.\d{1,3}$/', $v)) {
            return null;
        }
        $tags = array_values(array_filter((array)($j['tags'] ?? []), fn($t) => is_string($t) && preg_match('/^[a-z]{1,20}$/', $t)));
        $date = (string)($j['date'] ?? '');
        if (strtotime($date) === false || strlen($date) > 32) {
            return null;
        }
        return ['version' => $v, 'tags' => $tags, 'date' => date('Y-m-d', (int)strtotime($date))];
    }

    /** HTTPS GET of a php.net URL: verified TLS, no proxy surprises, 10 s, 256 KiB. */
    function phpsec_http_get(string $url): ?string
    {
        // OPNMGR_PHPSEC_OFFLINE=1: no network (tests, air-gapped installations); the baseline is used on its own.
        if (!str_starts_with($url, PHPSEC_FEED_URL) || !function_exists('curl_init') || getenv('OPNMGR_PHPSEC_OFFLINE') === '1') {
            return null;
        }
        $body = '';
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => false, CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 10,
            CURLOPT_USERAGENT => 'OPNManager-PHPSecurity/1',
            CURLOPT_WRITEFUNCTION => function ($ch, string $chunk) use (&$body): int {
                $body .= $chunk;
                return strlen($body) > 262144 ? 0 : strlen($chunk);
            }]);
        $ok = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return $ok && $code === 200 ? $body : null;
    }

    /**
     * Refresh the cached php.net data for the branches in the baseline. Keeps the last-known-good entry of any branch
     * whose fetch failed. @return array{ok:bool, fetched:int, failed:string[]}
     */
    function phpsec_refresh_advisories(array $baseline, ?callable $get = null, ?int $now = null, ?array $branches = null): array
    {
        $get = $get ?? 'phpsec_http_get';
        $cache = phpsec_advisory_cache() ?? ['fetched_at' => 0, 'branches' => []];
        $failed = [];
        $fetched = 0;
        foreach ($branches ?? array_keys($baseline['upstream']) as $branch) {
            if (!isset($baseline['upstream'][$branch])) { continue; }
            if (($baseline['upstream'][$branch]['minimum'] ?? null) === null) { continue; }
            $rel = phpsec_fetch_release((string)$branch, $get);
            if ($rel === null) { $failed[] = (string)$branch; continue; }
            $cache['branches'][(string)$branch] = $rel;
            $fetched++;
        }
        if ($fetched > 0) {
            $cache['fetched_at'] = $now ?? time();
            phpsec_setting_put('php_security_advisory_cache', json_encode($cache, JSON_UNESCAPED_SLASHES));
        }
        phpsec_setting_put('php_security_advisory_error', $failed ? 'php.net release data could not be fetched for ' . implode(', ', $failed) : '');
        return ['ok' => $fetched > 0 && !$failed, 'fetched' => $fetched, 'failed' => $failed];
    }

    /**
     * Collect, evaluate and (unless $store is false) store the result, notifying and auditing a change.
     * $opt passes through to phpsec_collect(); $opt['baseline_file'] checks against another baseline (an update's).
     */
    function phpsec_run(array $opt = [], bool $store = true, string $trigger = 'manual'): array
    {
        $baseline = phpsec_baseline($opt['baseline_file'] ?? null);
        $facts = phpsec_collect($opt);
        $result = phpsec_evaluate($facts, $baseline, [
            'now' => $opt['now'] ?? time(),
            'advisory_cache' => $store ? phpsec_advisory_cache() : ($opt['advisory_cache'] ?? null),
            'wrapper_installed' => is_file($opt['wrapper'] ?? PHPSEC_WRAPPER),
            'remediation' => phpsec_remediation_record($opt['remediation_file'] ?? null),
        ]);
        $result['trigger'] = $trigger;
        if ($store) {
            phpsec_store($result, $trigger);
        }
        return $result;
    }

    /** Store a result; audit and notify when its findings changed (deduplicated by fingerprint). */
    function phpsec_store(array $result, string $trigger): void
    {
        $prev = phpsec_last_result();
        phpsec_setting_put('php_security_result', json_encode($result, JSON_UNESCAPED_SLASHES));
        if ($result['status'] === 'green') {
            phpsec_setting_put('php_security_last_good', (string)$result['checked_at']);
        }
        $changed = !$prev || ($prev['fingerprint'] ?? '') !== $result['fingerprint'];
        if (!$changed) {
            return;
        }
        if (function_exists('audit_log')) {
            audit_log('system.php_security', ['object_type' => 'system', 'object_id' => 'php', 'success' => $result['status'] !== 'red',
                'message' => 'PHP security: ' . $result['summary'] . " ({$trigger})",
                'metadata' => ['status' => $result['status'], 'previous' => $prev['status'] ?? null, 'fingerprint' => $result['fingerprint'],
                               'branch' => $result['branch'], 'packages' => array_map(fn($p) => $p['name'] . ' ' . $p['installed'], $result['packages'])]]);
        }
        error_log('OPNManager PHP security: ' . strtoupper($result['status']) . ' - ' . $result['summary']);
        if (in_array($result['status'], ['red', 'yellow'], true) && phpsec_setting('php_security_notified') !== $result['fingerprint']) {
            phpsec_notify($result);
            phpsec_setting_put('php_security_notified', $result['fingerprint']);
        }
    }

    /**
     * Tell the administrators once per distinct finding: the dashboard attention list reads the stored result; email goes
     * through the existing alert mailer when one is configured and red findings are not muted.
     */
    function phpsec_notify(array $result): void
    {
        if ($result['status'] !== 'red') {
            return;
        }
        try {
            if (!function_exists('send_email_alert') && is_file(__DIR__ . '/../alerts.php')) {
                require_once __DIR__ . '/../alerts.php';
            }
            if (!function_exists('send_email_alert')) {
                return;
            }
            $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
            $items = '';
            foreach ($result['checks'] as $c) {
                if ($c['status'] === 'red') { $items .= '<li>' . $h($c['title']) . '</li>'; }
            }
            $cmd = (string)($result['remediation']['command'] ?? '');
            // Sent only when email alerts and the critical level are enabled (alert settings).
            send_email_alert('critical', 'php_security', 'OPNManager: PHP security update required',
                '<p>PHP on the OPNManager server: ' . $h($result['summary']) . '</p><ul>' . $items . '</ul>'
                . ($cmd !== '' ? '<p>Remediate on the server: <code>' . $h($cmd) . '</code></p>' : ''));
        } catch (Throwable $e) {
            error_log('php security notify: ' . get_class($e));
        }
    }

    /** The colour, label and icon of a status for the UI. */
    function phpsec_status_meta(string $status): array
    {
        return ['green' => ['success', 'Verified and patched', 'fa-shield-check'], 'yellow' => ['warning', 'Attention needed', 'fa-triangle-exclamation'],
                'red' => ['danger', 'Vulnerable or unsupported', 'fa-circle-xmark'], 'gray' => ['neutral', 'Unable to verify', 'fa-circle-question']][$status]
            ?? ['neutral', 'Unable to verify', 'fa-circle-question'];
    }
}
