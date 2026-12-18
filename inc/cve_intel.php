<?php
/**
 * Exploitation data for reported CVEs (3.131.0, migration 0082): CISA Known Exploited Vulnerabilities (KEV) and FIRST
 * EPSS scores, shown beside each firewall's vulnerable packages (inc/firewall_vulns.php) so the advisories that matter
 * stand out from the long tail.
 *
 *   KEV   https://www.cisa.gov/known-exploited-vulnerabilities-catalog - CVEs CISA has evidence of exploitation in the
 *         wild for. The JSON catalog (about 2 MB) is stored whole. Public domain (U.S. Government work).
 *   EPSS  https://www.first.org/epss/ - the Exploit Prediction Scoring System: the probability that a CVE is exploited
 *         in the next 30 days, recomputed daily for every published CVE. The daily CSV (about 3 MB compressed, 430,000
 *         rows) is downloaded whole and only the scores of CVEs some firewall reports are kept. Free to use; FIRST
 *         requests attribution when it is used in products (credited in docs/SECURITY_CENTER.md).
 *
 * Privacy: both files are downloaded whole, never queried per CVE, so nothing about the fleet leaves the server.
 * Safety: a download that fails, is malformed, is far smaller than the last good one, or (EPSS) covers too few CVEs
 * changes nothing; the previous data stays. Refreshed by cron/security_feed_refresh.php: KEV every 12 hours (with a
 * conditional request), EPSS daily, and sooner when a firewall reports a CVE that has no score yet.
 * Off switch: the setting cve_intel_enabled = 0 stops the downloads; stored data is still shown.
 */

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/cve_intel_parse.php';

if (!defined('CVE_INTEL_KEV_URL'))      { define('CVE_INTEL_KEV_URL', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'); }
if (!defined('CVE_INTEL_EPSS_URL'))     { define('CVE_INTEL_EPSS_URL', 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'); }
if (!defined('CVE_INTEL_KEV_MAX'))      { define('CVE_INTEL_KEV_MAX', 16 * 1024 * 1024); }
if (!defined('CVE_INTEL_EPSS_MAX'))     { define('CVE_INTEL_EPSS_MAX', 32 * 1024 * 1024); }
// The published files hold about 1,900 KEV entries and 430,000 EPSS scores; anything far below that is a broken or
// truncated download, not a catalog that shrank.
if (!defined('CVE_INTEL_KEV_MIN'))      { define('CVE_INTEL_KEV_MIN', 500); }
if (!defined('CVE_INTEL_EPSS_MIN'))     { define('CVE_INTEL_EPSS_MIN', 100000); }
if (!defined('CVE_INTEL_SHRINK_PCT'))   { define('CVE_INTEL_SHRINK_PCT', 20); }
// A score at or above this is shown as elevated (FIRST's own examples use 10% as a high-priority cut-off).
if (!defined('CVE_INTEL_EPSS_HIGH'))    { define('CVE_INTEL_EPSS_HIGH', 0.1); }

if (!function_exists('cve_intel_enabled')) {
    function cve_intel_enabled(): bool
    {
        try {
            $q = db()->prepare("SELECT `value` FROM settings WHERE `name` = 'cve_intel_enabled'");
            $q->execute();
            $v = $q->fetchColumn();
        } catch (Throwable $e) {
            return false;
        }
        return $v === false || (string)$v !== '0';
    }

    /**
     * CVEs some firewall reports (vulnerable packages). Keyed CVE => true.
     * @return array<string, bool>
     */
    function cve_intel_wanted(): array
    {
        $out = [];
        foreach (db()->query("SELECT DISTINCT cves FROM firewall_vulnerable_packages WHERE cves <> ''")->fetchAll(PDO::FETCH_COLUMN) as $list) {
            foreach (explode(',', (string)$list) as $c) {
                if (($c = cve_intel_cve($c)) !== null) {
                    $out[$c] = true;
                }
            }
        }
        return $out;
    }

    /** The stored state of one source ('kev' or 'epss'). */
    function cve_intel_source(string $source): array
    {
        $q = db()->prepare('SELECT * FROM cve_intel_sources WHERE source = ?');
        $q->execute([$source]);
        $r = $q->fetch(PDO::FETCH_ASSOC);
        if (!$r) {
            db()->prepare('INSERT IGNORE INTO cve_intel_sources (source) VALUES (?)')->execute([$source]);
            $r = ['source' => $source, 'version' => null, 'entries' => 0, 'etag' => null, 'last_modified' => null, 'last_attempt_at' => null,
                  'last_success_at' => null, 'next_refresh_at' => null, 'consecutive_failures' => 0, 'last_error' => null];
        }
        return $r;
    }

    /** Is a download of $source due? EPSS is also due, after 6 hours, when a newly reported CVE has no score yet. */
    function cve_intel_due(string $source, ?int $now = null): bool
    {
        $now ??= time();
        $s = cve_intel_source($source);
        if ($s['next_refresh_at'] === null || strtotime((string)$s['next_refresh_at']) <= $now) {
            return true;
        }
        // A CVE first reported after the last good EPSS download may have a score already: look sooner than a day.
        // Only new reports count, so a CVE EPSS never scores does not cause a download every six hours.
        if ($source === 'epss' && (int)$s['consecutive_failures'] === 0 && $s['last_success_at'] !== null
            && ($s['last_attempt_at'] === null || strtotime((string)$s['last_attempt_at']) <= $now - 6 * 3600)) {
            $q = db()->prepare("SELECT cves FROM firewall_vulnerable_packages WHERE cves <> '' AND first_seen_at > ?");
            $q->execute([$s['last_success_at']]);
            $new = [];
            foreach ($q->fetchAll(PDO::FETCH_COLUMN) as $list) {
                foreach (explode(',', (string)$list) as $c) {
                    if (($c = cve_intel_cve($c)) !== null) { $new[$c] = true; }
                }
            }
            if ($new) {
                $have = cve_intel_lookup(array_keys($new));
                return (bool)array_filter($have, fn($i) => $i['epss'] === null);
            }
        }
        return false;
    }

    /** Record an attempt that changed nothing; back off 1, 2, 4 ... hours up to a day. */
    function cve_intel_fail(string $source, string $error, ?int $now = null): array
    {
        $now ??= time();
        $s = cve_intel_source($source);
        $n = (int)$s['consecutive_failures'] + 1;
        $wait = min(86400, 3600 * (2 ** min(5, $n - 1)));
        db()->prepare('UPDATE cve_intel_sources SET last_attempt_at = ?, next_refresh_at = ?, consecutive_failures = ?, last_error = ? WHERE source = ?')
            ->execute([date('Y-m-d H:i:s', $now), date('Y-m-d H:i:s', $now + $wait), $n, mb_substr($error, 0, 500), $source]);
        return ['outcome' => 'failed', 'detail' => $error];
    }

    function cve_intel_ok(string $source, array $set, int $interval, ?int $now = null): void
    {
        $now ??= time();
        $prev = cve_intel_source($source);
        $set += ['version' => $prev['version'], 'entries' => (int)$prev['entries'], 'etag' => $prev['etag'], 'last_modified' => $prev['last_modified']];
        db()->prepare('UPDATE cve_intel_sources SET version = ?, entries = ?, etag = ?, last_modified = ?, last_attempt_at = ?, last_success_at = ?,
                       next_refresh_at = ?, consecutive_failures = 0, last_error = NULL WHERE source = ?')
            ->execute([$set['version'], $set['entries'], $set['etag'], $set['last_modified'], date('Y-m-d H:i:s', $now), date('Y-m-d H:i:s', $now),
                       date('Y-m-d H:i:s', $now + $interval), $source]);
    }

    /**
     * Download over HTTPS with the feed engine's transport (address pinning, redirect and size limits). The test seam
     * $GLOBALS['CVE_INTEL_FETCH'] = fn(string $url, array $headers): array{ok, status, headers, body, error} replaces it.
     */
    function cve_intel_http(string $url, array $headers, int $maxBytes): array
    {
        if (isset($GLOBALS['CVE_INTEL_FETCH']) && is_callable($GLOBALS['CVE_INTEL_FETCH'])) {
            return ($GLOBALS['CVE_INTEL_FETCH'])($url, $headers) + ['ok' => false, 'status' => 0, 'headers' => [], 'body' => '', 'error' => ''];
        }
        require_once __DIR__ . '/security/feeds.php';
        return security_feed_http($url, $headers, $maxBytes, 120);
    }

    /**
     * Replace the stored KEV catalog or EPSS scores in one transaction, in batches. Fixed statements per table: nothing
     * from the downloaded data reaches the SQL text.
     */
    function cve_intel_replace(string $which, array $rows): void
    {
        $sql = [
            'kev'  => ['DELETE FROM cve_kev', 'INSERT INTO cve_kev (cve, vendor, product, name, date_added, due_date, ransomware) VALUES ', '(?, ?, ?, ?, ?, ?, ?)'],
            'epss' => ['DELETE FROM cve_epss', 'INSERT INTO cve_epss (cve, epss, percentile, score_date) VALUES ', '(?, ?, ?, ?)'],
        ][$which] ?? null;
        if ($sql === null) {
            throw new InvalidArgumentException('unknown dataset');
        }
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $pdo->exec($sql[0]);
            foreach (array_chunk($rows, 500) as $chunk) {
                $pdo->prepare($sql[1] . implode(', ', array_fill(0, count($chunk), $sql[2])))->execute(array_merge(...$chunk));
            }
            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }

    /** Refresh the KEV catalog. */
    function cve_intel_refresh_kev(?int $now = null): array
    {
        $s = cve_intel_source('kev');
        $headers = ['Accept: application/json'];
        if ($s['etag'])          { $headers[] = 'If-None-Match: ' . $s['etag']; }
        if ($s['last_modified']) { $headers[] = 'If-Modified-Since: ' . $s['last_modified']; }
        $r = cve_intel_http(CVE_INTEL_KEV_URL, $headers, CVE_INTEL_KEV_MAX);
        if (!$r['ok']) {
            return cve_intel_fail('kev', 'download failed: ' . ($r['error'] ?: 'HTTP ' . $r['status']), $now);
        }
        if ((int)$r['status'] === 304 && (int)$s['entries'] > 0) {
            cve_intel_ok('kev', [], 12 * 3600, $now);
            return ['outcome' => 'not_modified', 'detail' => 'catalog ' . $s['version'] . ' unchanged'];
        }
        $p = cve_intel_parse_kev((string)$r['body']);
        if ($p === null) {
            return cve_intel_fail('kev', 'not the KEV catalog (unparseable JSON)', $now);
        }
        $n = count($p['rows']);
        if ($n < CVE_INTEL_KEV_MIN || ((int)$s['entries'] > 0 && $n < (int)$s['entries'] * (100 - CVE_INTEL_SHRINK_PCT) / 100)) {
            return cve_intel_fail('kev', "refused: {$n} entries (last good catalog: {$s['entries']})", $now);
        }
        $rows = [];
        foreach ($p['rows'] as $cve => $v) {
            $rows[] = [$cve, $v['vendor'], $v['product'], $v['name'], $v['date_added'], $v['due_date'], $v['ransomware']];
        }
        cve_intel_replace('kev', $rows);
        cve_intel_ok('kev', ['version' => $p['version'] ?: null, 'entries' => $n,
                             'etag' => cve_intel_text($r['headers']['etag'] ?? '', 255) ?: null,
                             'last_modified' => cve_intel_text($r['headers']['last-modified'] ?? '', 64) ?: null], 12 * 3600, $now);
        return ['outcome' => 'updated', 'detail' => "catalog {$p['version']}: {$n} known exploited CVEs"];
    }

    /** Refresh EPSS scores for the CVEs firewalls report. Downloaded unconditionally: what is kept depends on the fleet. */
    function cve_intel_refresh_epss(?int $now = null): array
    {
        $r = cve_intel_http(CVE_INTEL_EPSS_URL, ['Accept: application/gzip, text/csv'], CVE_INTEL_EPSS_MAX);
        if (!$r['ok'] || (int)$r['status'] !== 200) {
            return cve_intel_fail('epss', 'download failed: ' . ($r['error'] ?: 'HTTP ' . $r['status']), $now);
        }
        $wanted = cve_intel_wanted();
        $p = cve_intel_parse_epss((string)$r['body'], $wanted);
        if ($p === null) {
            return cve_intel_fail('epss', 'not an EPSS score file', $now);
        }
        if ($p['total'] < CVE_INTEL_EPSS_MIN) {
            return cve_intel_fail('epss', "refused: scores for only {$p['total']} CVEs (truncated download?)", $now);
        }
        $rows = [];
        foreach ($p['rows'] as $cve => $v) {
            $rows[] = [$cve, round($v['epss'], 5), round($v['percentile'], 5), $p['score_date']];
        }
        cve_intel_replace('epss', $rows);
        cve_intel_ok('epss', ['version' => $p['score_date'], 'entries' => $p['total']], 24 * 3600, $now);
        return ['outcome' => 'updated', 'detail' => sprintf('scores of %s: %d of %d reported CVEs scored (%d CVEs in the file)',
                                                          $p['score_date'] ?? 'unknown date', count($rows), count($wanted), $p['total'])];
    }

    /**
     * Refresh whatever is due. Returns source => result; empty when switched off or nothing is due.
     * @return array<string, array{outcome:string, detail:string}>
     */
    function cve_intel_refresh_due(?int $now = null): array
    {
        if (!cve_intel_enabled()) {
            return [];
        }
        $out = [];
        foreach (['kev' => 'cve_intel_refresh_kev', 'epss' => 'cve_intel_refresh_epss'] as $src => $fn) {
            if (!cve_intel_due($src, $now)) {
                continue;
            }
            try {
                $out[$src] = $fn($now);
            } catch (Throwable $e) {
                $out[$src] = cve_intel_fail($src, 'not stored: ' . $e->getMessage(), $now);
            }
        }
        return $out;
    }

    /**
     * Exploitation data for a list of CVEs. Unknown CVEs get kev = null, epss = null.
     * @param list<string> $cves
     * @return array<string, array{kev:?array, epss:?float, percentile:?float}>
     */
    function cve_intel_lookup(array $cves): array
    {
        $ids = [];
        foreach ($cves as $c) {
            if (($c = cve_intel_cve($c)) !== null) {
                $ids[$c] = true;
            }
        }
        $out = array_map(fn() => ['kev' => null, 'epss' => null, 'percentile' => null], $ids);
        if (!$ids) {
            return $out;
        }
        try {
            foreach (array_chunk(array_keys($ids), 500) as $chunk) {
                $ph = implode(',', array_fill(0, count($chunk), '?'));
                $q = db()->prepare("SELECT * FROM cve_kev WHERE cve IN ({$ph})");
                $q->execute($chunk);
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                    $out[$r['cve']]['kev'] = $r;
                }
                $q = db()->prepare("SELECT cve, epss, percentile FROM cve_epss WHERE cve IN ({$ph})");
                $q->execute($chunk);
                foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                    $out[$r['cve']]['epss'] = (float)$r['epss'];
                    $out[$r['cve']]['percentile'] = (float)$r['percentile'];
                }
            }
        } catch (Throwable $e) {
            // Tables absent (migration 0082 not applied): no exploitation data, the rest of the page still renders.
        }
        return $out;
    }

    /** Has $source ever been downloaded successfully? (Before that, "not in KEV" means nothing.) */
    function cve_intel_loaded(string $source): bool
    {
        try {
            return cve_intel_source($source)['last_success_at'] !== null;
        } catch (Throwable $e) {
            return false;
        }
    }

    /** One line saying which data is in use, for the pages that show it. */
    function cve_intel_status_line(): string
    {
        try {
            $k = cve_intel_source('kev');
            $e = cve_intel_source('epss');
        } catch (Throwable $ex) {
            return 'Exploitation data not available.';
        }
        $parts = [];
        $parts[] = $k['last_success_at'] ? 'CISA KEV catalog ' . ($k['version'] ?: substr((string)$k['last_success_at'], 0, 10)) : 'CISA KEV not downloaded yet';
        $parts[] = $e['last_success_at'] ? 'EPSS scores of ' . ($e['version'] ?: substr((string)$e['last_success_at'], 0, 10)) : 'EPSS not downloaded yet';
        if (!cve_intel_enabled()) {
            $parts[] = 'downloads switched off';
        }
        return implode('; ', $parts) . '.';
    }
}
