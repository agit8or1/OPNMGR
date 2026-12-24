<?php
/**
 * Security Center: geographic restrictions (3.90.0).
 *
 * Data: DB-IP "IP to Country Lite" (CC BY 4.0, attribution "IP Geolocation by DB-IP"), a monthly gzipped CSV of
 * (first IP, last IP, country) ranges for IPv4 and IPv6, about 700,000 rows. Unlike MaxMind GeoLite2, its licence
 * allows OPNManager to process it centrally and serve country lists to managed firewalls.
 *
 *   download (cron/CLI only: ~30 MB) -> stream-parse and validate every range -> compressed version
 *   -> sanity checks (minimum size, malformed share, large change or a vanished country = held for review)
 *   -> last-known-good kept; earlier versions re-activatable
 *
 * Per-country CIDR lists are computed on demand (range -> CIDR on binary strings, IPv4 and IPv6) and cached per
 * dataset and selection. A `geo_restriction` policy component renders a URL-table alias plus one rule that blocks
 * sources (or destinations) IN the served list. The list is always a block list, so an empty or not-yet-fetched
 * table blocks nothing (fails open) rather than everything:
 *   allow mode (inbound): the complement - every address outside the allowed countries, except special-use ranges,
 *       the manager's and firewall's own addresses and manual allow entries; public addresses with no country in
 *       the dataset are therefore blocked, private upstream networks are not;
 *   block mode: the listed countries, minus protected addresses and manual allow entries; unresolved addresses
 *       are not blocked.
 * GeoIP is supplemental: it never replaces authentication or access control.
 *
 * Test seam: SECURITY_FEED_TRANSPORT (feeds.php); setting security_geo_min_ranges.
 *
 * @since 3.90.0
 */

require_once __DIR__ . '/reputation.php';
require_once __DIR__ . '/countries.php';

const SECURITY_GEO_SLUG = 'dbip-country-lite';
const SECURITY_GEO_PRESETS = [
    'us' => ['label' => 'United States only', 'countries' => ['US']],
    'us_ca' => ['label' => 'United States and Canada', 'countries' => ['US', 'CA']],
    'selected' => ['label' => 'Selected countries only', 'countries' => []],
    'custom' => ['label' => 'Custom (block selected countries)', 'countries' => []],
];

// --- binary address arithmetic ------------------------------------------------------------------------------------

if (!function_exists('security_geo_bin_inc')) {
    /** $bin + 1, or null on overflow. */
    function security_geo_bin_inc(string $bin): ?string
    {
        for ($i = strlen($bin) - 1; $i >= 0; $i--) {
            $o = ord($bin[$i]);
            if ($o < 255) {
                $bin[$i] = chr($o + 1);
                return $bin;
            }
            $bin[$i] = "\0";
        }
        return null;
    }

    /** Last address of the block ($bin / $prefix). */
    function security_geo_block_end(string $bin, int $prefix): string
    {
        $out = '';
        $len = strlen($bin);
        for ($i = 0; $i < $len; $i++) {
            $keep = max(0, min(8, $prefix - $i * 8));
            $out .= chr(ord($bin[$i]) | (~((0xFF << (8 - $keep)) & 0xFF) & 0xFF));
        }
        return $out;
    }

    /** Smallest set of CIDRs covering [start, end] exactly (both binary, same length). */
    function security_geo_range_to_cidrs(string $start, string $end): array
    {
        $out = [];
        $bits = strlen($start) * 8;
        $guard = 0;
        while (strcmp($start, $end) <= 0 && $guard++ < 300) {
            // Largest aligned block starting at $start that does not pass $end.
            $prefix = 0;
            while ($prefix < $bits && security_net_mask($start, $prefix) !== $start) {
                $prefix++;
            }
            while (strcmp(security_geo_block_end($start, $prefix), $end) > 0) {
                $prefix++;
            }
            $out[] = inet_ntop($start) . '/' . $prefix;
            $next = security_geo_bin_inc(security_geo_block_end($start, $prefix));
            if ($next === null) {
                break;
            }
            $start = $next;
        }
        return $out;
    }
}

// --- dataset ------------------------------------------------------------------------------------------------------

if (!function_exists('security_geo_provider')) {
    function security_geo_provider(): ?array
    {
        $s = db()->prepare('SELECT * FROM security_feed_providers WHERE slug = ?');
        $s->execute([SECURITY_GEO_SLUG]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function security_geo_active(): ?array
    {
        $r = db()->query('SELECT id, provider_id, version, status, ranges, ipv4_ranges, ipv6_ranges, unresolved, countries, sha256, source_month,
                                 fetched_at, activated_at, activated_by FROM security_geo_datasets WHERE status = "active" ORDER BY id DESC LIMIT 1')
            ->fetch(PDO::FETCH_ASSOC);
        return $r ?: null;
    }

    /** Source URL for a month ("YYYY-MM"). */
    function security_geo_url(array $p, string $month): string
    {
        return str_replace('{YYYY-MM}', $month, (string)$p['source_url']);
    }

    /**
     * Download, parse and version the dataset. Intended for the CLI (cron): the file is about 30 MB.
     * @return array{outcome:string, detail:string}
     */
    function security_geo_refresh(string $actor = 'system', bool $force = false): array
    {
        $p = security_geo_provider();
        if (!$p) {
            return ['outcome' => 'failed', 'detail' => 'geolocation provider missing'];
        }
        if (!$force && !(int)$p['enabled']) {
            return ['outcome' => 'skipped', 'detail' => 'geolocation dataset disabled'];
        }
        $pid = (int)$p['id'];
        db()->prepare('UPDATE security_feed_providers SET last_attempt_at = NOW() WHERE id = ?')->execute([$pid]);
        $fail = function (string $why) use ($p, $pid, $actor) {
            db()->prepare('UPDATE security_feed_providers SET consecutive_failures = consecutive_failures + 1, last_error = ?, next_refresh_at = ? WHERE id = ?')
                ->execute([mb_substr($why, 0, 255), security_feed_schedule_next($p, true), $pid]);
            security_feed_event($pid, 'failed', $why, $actor);
            return ['outcome' => 'failed', 'detail' => $why];
        };
        $active = security_geo_active();
        $r = null;
        $month = '';
        foreach ([date('Y-m'), date('Y-m', strtotime('first day of last month'))] as $m) {
            $month = $m;
            if ($active && $active['source_month'] === $m && !$force) {
                db()->prepare('UPDATE security_feed_providers SET consecutive_failures = 0, last_error = NULL, last_success_at = NOW(), next_refresh_at = ? WHERE id = ?')
                    ->execute([security_feed_schedule_next($p, false), $pid]);
                security_feed_event($pid, 'unchanged', "the {$m} dataset is already active", $actor);
                return ['outcome' => 'unchanged', 'detail' => "the {$m} dataset is already active"];
            }
            $r = security_feed_http(security_geo_url($p, $m), ['Accept: */*'], max(65536, (int)$p['max_bytes']), 300);
            if ($r['ok'] || $r['status'] !== 404) {
                break;   // a new month may not be published yet: then try the previous month
            }
        }
        if (!$r['ok']) {
            return $fail($r['error'] ?: 'HTTP ' . $r['status']);
        }
        $tmp = tempnam(sys_get_temp_dir(), 'opnmgr-geo-');
        file_put_contents($tmp, $r['body']);
        unset($r);
        $parsed = security_geo_parse_file($tmp);
        @unlink($tmp);
        if ($parsed['error'] !== '') {
            return $fail('dataset rejected: ' . $parsed['error'] . ($active ? '; the previous dataset stays in use' : ''));
        }
        $min = max(1, (int)security_setting('security_geo_min_ranges', '100000'));
        $status = 'active';
        $reason = null;
        if ($parsed['ranges'] < $min) {
            return $fail("dataset rejected: only {$parsed['ranges']} ranges (at least {$min} expected)" . ($active ? '; the previous dataset stays in use' : ''));
        }
        if ($parsed['malformed'] > max(10, (int)ceil($parsed['lines'] * 0.01))) {
            return $fail("dataset rejected: {$parsed['malformed']} of {$parsed['lines']} lines malformed" . ($active ? '; the previous dataset stays in use' : ''));
        }
        if ($active && $parsed['sha256'] === $active['sha256']) {
            db()->prepare('UPDATE security_feed_providers SET consecutive_failures = 0, last_error = NULL, last_success_at = NOW(), next_refresh_at = ? WHERE id = ?')
                ->execute([security_feed_schedule_next($p, false), $pid]);
            security_feed_event($pid, 'unchanged', 'downloaded; identical to the active dataset', $actor);
            return ['outcome' => 'unchanged', 'detail' => 'identical to the active dataset'];
        }
        if ($active) {
            $pct = abs($parsed['ranges'] - (int)$active['ranges']) * 100 / max(1, (int)$active['ranges']);
            $before = json_decode((string)$active['countries'], true) ?: [];
            $vanished = array_keys(array_filter($before, fn($n, $cc) => $n >= 50 && empty($parsed['countries'][$cc]), ARRAY_FILTER_USE_BOTH));
            if ($pct > (int)$p['max_change_pct']) {
                [$status, $reason] = ['held', sprintf('%d%% change in the number of ranges exceeds the %d%% limit: review before use', $pct, $p['max_change_pct'])];
            } elseif ($vanished) {
                [$status, $reason] = ['held', 'countries disappeared from the dataset (' . implode(', ', array_slice($vanished, 0, 10)) . '): review before use'];
            }
        }
        $ver = (int)db()->query('SELECT COALESCE(MAX(version), 0) + 1 FROM security_geo_datasets')->fetchColumn();
        db()->beginTransaction();
        if ($status === 'active') {
            db()->exec('UPDATE security_geo_datasets SET status = "superseded" WHERE status IN ("active", "held")');
        }
        db()->prepare('INSERT INTO security_geo_datasets (provider_id, version, status, ranges, ipv4_ranges, ipv6_ranges, unresolved, countries, sha256, data,
                           source_month, reason, fetched_at, activated_at, activated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?)')
            ->execute([$pid, $ver, $status, $parsed['ranges'], $parsed['v4'], $parsed['v6'], $parsed['unresolved'], json_encode($parsed['countries']),
                       $parsed['sha256'], $parsed['data'], $month, $reason, $status === 'active' ? date('Y-m-d H:i:s') : null, $status === 'active' ? $actor : null]);
        db()->commit();
        security_geo_prune();
        db()->prepare('UPDATE security_feed_providers SET consecutive_failures = 0, last_error = NULL, last_success_at = NOW(), next_refresh_at = ? WHERE id = ?')
            ->execute([security_feed_schedule_next($p, false), $pid]);
        $detail = "version {$ver} ({$month}): {$parsed['ranges']} ranges, " . count($parsed['countries']) . " countries" . ($reason ? "; held: {$reason}" : '');
        security_feed_event($pid, $status === 'held' ? 'held' : 'updated', $detail, $actor);
        return ['outcome' => $status === 'held' ? 'held' : 'updated', 'detail' => $detail];
    }

    /**
     * Stream-parse a (gzipped or plain) CSV of first,last,country[,...] into the stored form.
     * @return array{error:string, ranges:int, v4:int, v6:int, unresolved:int, malformed:int, lines:int, countries:array, sha256:string, data:string}
     */
    function security_geo_parse_file(string $path): array
    {
        $out = ['error' => '', 'ranges' => 0, 'v4' => 0, 'v6' => 0, 'unresolved' => 0, 'malformed' => 0, 'lines' => 0, 'countries' => [], 'sha256' => '', 'data' => ''];
        $fh = @gzopen($path, 'rb');   // gzopen reads plain files transparently
        if (!$fh) {
            $out['error'] = 'cannot read the download';
            return $out;
        }
        $ctx = deflate_init(ZLIB_ENCODING_DEFLATE, ['level' => 6]);
        $hash = hash_init('sha256');
        $data = '';
        while (($line = gzgets($fh, 4096)) !== false) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $out['lines']++;
            $c = str_getcsv($line, ',', '"', '');
            $a = trim((string)($c[0] ?? ''), " \"");
            $b = trim((string)($c[1] ?? ''), " \"");
            $cc = strtoupper(trim((string)($c[2] ?? ''), " \""));
            $sa = @inet_pton($a);
            $sb = @inet_pton($b);
            if ($out['lines'] === 1 && $sa === false) {
                $out['lines']--;   // header row
                continue;
            }
            if ($sa === false || $sb === false || strlen($sa) !== strlen($sb) || strcmp($sa, $sb) > 0 || !preg_match('/^[A-Z]{2}$/', $cc)) {
                $out['malformed']++;
                continue;
            }
            if ($cc === 'ZZ' || !isset(SECURITY_GEO_COUNTRIES[$cc])) {
                $out['unresolved']++;   // reserved / unassigned: no country
                continue;
            }
            $row = inet_ntop($sa) . ',' . inet_ntop($sb) . ',' . $cc . "\n";
            $data .= deflate_add($ctx, $row, ZLIB_NO_FLUSH);
            hash_update($hash, $row);
            $out['ranges']++;
            $out[strlen($sa) === 4 ? 'v4' : 'v6']++;
            $out['countries'][$cc] = ($out['countries'][$cc] ?? 0) + 1;
        }
        gzclose($fh);
        $data .= deflate_add($ctx, '', ZLIB_FINISH);
        ksort($out['countries']);
        $out['sha256'] = hash_final($hash);
        $out['data'] = $data;
        if ($out['lines'] === 0) {
            $out['error'] = 'empty file';
        }
        return $out;
    }

    function security_geo_prune(): void
    {
        $ids = array_map('intval', db()->query('SELECT id FROM security_geo_datasets WHERE status <> "active" ORDER BY version DESC')->fetchAll(PDO::FETCH_COLUMN));
        $drop = array_slice($ids, 2);
        if ($drop) {
            $in = implode(',', array_fill(0, count($drop), '?'));
            db()->prepare("DELETE FROM security_geo_cache WHERE dataset_id IN ({$in})")->execute($drop);
            db()->prepare("DELETE FROM security_geo_datasets WHERE id IN ({$in})")->execute($drop);
        }
    }

    /** Approve a held dataset or roll back to an earlier one. */
    function security_geo_activate(int $datasetId, string $actor): array
    {
        $s = db()->prepare('SELECT id, version, status FROM security_geo_datasets WHERE id = ?');
        $s->execute([$datasetId]);
        $v = $s->fetch(PDO::FETCH_ASSOC);
        if (!$v || !in_array($v['status'], ['held', 'superseded'], true)) {
            return ['ok' => false, 'error' => 'only a held or earlier dataset can be activated'];
        }
        db()->beginTransaction();
        db()->exec('UPDATE security_geo_datasets SET status = "superseded" WHERE status = "active"');
        db()->prepare('UPDATE security_geo_datasets SET status = "active", activated_at = NOW(), activated_by = ?, reason = NULL WHERE id = ?')->execute([$actor, $datasetId]);
        db()->commit();
        $p = security_geo_provider();
        if ($p) {
            security_feed_event((int)$p['id'], 'activated', "geolocation dataset version {$v['version']} activated", $actor);
        }
        audit_log('security.geo.activate', ['object_type' => 'security_geo_dataset', 'object_id' => $datasetId, 'message' => "geolocation dataset version {$v['version']} activated"]);
        return ['ok' => true];
    }

    /** Iterate a dataset's ranges: $fn(string $startBin, string $endBin, string $cc). Return false from $fn to stop. */
    function security_geo_each(int $datasetId, callable $fn): void
    {
        $s = db()->prepare('SELECT data FROM security_geo_datasets WHERE id = ?');
        $s->execute([$datasetId]);
        $blob = $s->fetchColumn();
        if (!is_string($blob) || $blob === '') {
            return;
        }
        $ctx = inflate_init(ZLIB_ENCODING_DEFLATE);
        $buf = '';
        $len = strlen($blob);
        // 3.146.2: walk each chunk by offset and trim it once. Re-copying the rest of the buffer after every line
        // (substr($buf, $nl + 1)) was quadratic: the 711,225-range dataset took over 100 s, every geo list request hit
        // PHP's 30 s limit before its result could be cached, and pfSense got an HTTP 500 and an empty alias (the
        // rule was then skipped as "unresolvable"). Found on the lab firewall.
        for ($off = 0; $off < $len; $off += 262144) {
            $buf .= inflate_add($ctx, substr($blob, $off, 262144), $off + 262144 >= $len ? ZLIB_FINISH : ZLIB_SYNC_FLUSH);
            $pos = 0;
            while (($nl = strpos($buf, "\n", $pos)) !== false) {
                [$a, $b, $cc] = explode(',', substr($buf, $pos, $nl - $pos));
                $pos = $nl + 1;
                if ($fn(inet_pton($a), inet_pton($b), $cc) === false) {
                    return;
                }
            }
            $buf = (string)substr($buf, $pos);
        }
    }

    /** Country of an address in the active dataset, or null when it has none (unresolved). */
    function security_geo_country_of(string $ip, ?int $datasetId = null): ?string
    {
        $datasetId ??= (int)(security_geo_active()['id'] ?? 0);
        $bin = @inet_pton(explode('/', $ip)[0]);
        if (!$datasetId || $bin === false) {
            return null;
        }
        $found = null;
        security_geo_each($datasetId, function ($a, $b, $cc) use ($bin, &$found) {
            if (strlen($a) === strlen($bin) && strcmp($a, $bin) <= 0 && strcmp($bin, $b) <= 0) {
                $found = $cc;
                return false;
            }
            return true;
        });
        return $found;
    }

    /** Canonical CIDRs of the selected countries in a dataset (cached per dataset and selection). */
    function security_geo_cidrs(int $datasetId, array $countries): array
    {
        $countries = array_values(array_unique(array_filter(array_map('strtoupper', $countries), fn($c) => isset(SECURITY_GEO_COUNTRIES[$c]))));
        sort($countries);
        if (!$countries || !$datasetId) {
            return [];
        }
        $key = hash('sha256', implode(',', $countries));
        $c = db()->prepare('SELECT data FROM security_geo_cache WHERE dataset_id = ? AND cache_key = ?');
        $c->execute([$datasetId, $key]);
        $blob = $c->fetchColumn();
        if (is_string($blob)) {
            $t = @gzuncompress($blob);
            return $t === false || $t === '' ? [] : explode("\n", $t);
        }
        $want = array_flip($countries);
        $out = [];
        security_geo_each($datasetId, function ($a, $b, $cc) use ($want, &$out) {
            if (isset($want[$cc])) {
                foreach (security_geo_range_to_cidrs($a, $b) as $n) {
                    $out[] = $n;
                }
            }
            return true;
        });
        db()->prepare('INSERT INTO security_geo_cache (dataset_id, cache_key, entries, data, created_at) VALUES (?, ?, ?, ?, NOW())
                       ON DUPLICATE KEY UPDATE entries = VALUES(entries), data = VALUES(data), created_at = NOW()')
            ->execute([$datasetId, $key, count($out), gzcompress(implode("\n", $out), 6)]);
        return $out;
    }

    /** A canonical CIDR as an inclusive [start, end] binary range. */
    function security_geo_cidr_range(string $cidr): array
    {
        [$a, $p] = explode('/', $cidr);
        $bin = inet_pton($a);
        return [$bin, security_geo_block_end($bin, (int)$p)];
    }

    /**
     * CIDRs covering every address of one family that is NOT in $keep (list of [start,end] binary ranges).
     * Ranges are sorted and merged, and the gaps converted.
     */
    function security_geo_complement(array $keep, int $len): array
    {
        usort($keep, fn($x, $y) => strcmp($x[0], $y[0]));
        $out = [];
        $cursor = str_repeat("\0", $len);
        $done = false;
        foreach ($keep as [$a, $b]) {
            if ($done) {
                break;
            }
            if (strcmp($a, $cursor) > 0) {
                $prev = security_geo_bin_dec($a);
                foreach (security_geo_range_to_cidrs($cursor, $prev) as $n) {
                    $out[] = $n;
                }
            }
            if (strcmp($b, $cursor) >= 0) {
                $next = security_geo_bin_inc($b);
                if ($next === null) {
                    $done = true;
                } else {
                    $cursor = $next;
                }
            }
        }
        if (!$done) {
            foreach (security_geo_range_to_cidrs($cursor, str_repeat("\xff", $len)) as $n) {
                $out[] = $n;
            }
        }
        return $out;
    }

    function security_geo_bin_dec(string $bin): string
    {
        for ($i = strlen($bin) - 1; $i >= 0; $i--) {
            $o = ord($bin[$i]);
            if ($o > 0) {
                $bin[$i] = chr($o - 1);
                return $bin;
            }
            $bin[$i] = "\xff";
        }
        return $bin;
    }

    /**
     * Compose the list a firewall is served for a geo_restriction component. Always a BLOCK list:
     *   block mode: the listed countries, minus protected addresses and manual allow entries;
     *   allow mode: every address outside the allowed countries, special-use ranges, protected addresses and manual
     *               allow entries (so unresolved public addresses are blocked, private upstream networks are not).
     * @return array{entries:string[], dataset:?int, countries:array, kept:int, reason:string}
     */
    function security_geo_compose(int $firewallId, array $component): array
    {
        $active = security_geo_active();
        $res = ['entries' => [], 'dataset' => $active ? (int)$active['id'] : null, 'countries' => (array)($component['countries'] ?? []),
                'kept' => 0, 'reason' => ''];
        if (!$active) {
            $res['reason'] = 'no geolocation dataset is active';
            return $res;
        }
        $cs = db()->prepare('SELECT customer_id FROM firewalls WHERE id = ?');
        $cs->execute([$firewallId]);
        $cust = $cs->fetchColumn();
        $cust = $cust === false || $cust === null ? null : (int)$cust;
        $m = db()->prepare('SELECT value FROM security_manual_entries WHERE list_kind = "allow" AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())
                            AND (customer_id IS NULL OR customer_id <=> ?)');
        $m->execute([$cust]);
        // 3.113.0: the restriction's own trusted networks are never blocked either.
        $trusted = array_values(array_filter(array_map('strval', (array)($component['trusted_networks'] ?? [])), fn($n) => policy_valid_cidr($n) || policy_valid_ip($n)));
        $trusted = array_map(fn($n) => str_contains($n, '/') ? strtolower($n) : $n . (str_contains($n, ':') ? '/128' : '/32'), $trusted);
        $holes = array_values(array_unique(array_merge(security_rep_protected_addresses($firewallId), array_map('strval', $m->fetchAll(PDO::FETCH_COLUMN)), $trusted)));
        if (($component['mode'] ?? 'allow') === 'block') {
            $nets = security_geo_cidrs((int)$active['id'], $res['countries']);
            $res['entries'] = $holes ? security_rep_subtract_all($nets, $holes) : $nets;
            $res['kept'] = count($holes);
            return $res;
        }
        $cacheKey = hash('sha256', 'complement|' . implode(',', array_map('strtoupper', $res['countries'])) . '|' . implode(',', $holes));
        $c = db()->prepare('SELECT data FROM security_geo_cache WHERE dataset_id = ? AND cache_key = ?');
        $c->execute([(int)$active['id'], $cacheKey]);
        $blob = $c->fetchColumn();
        if (is_string($blob)) {
            $t = @gzuncompress($blob);
            $res['entries'] = $t === false || $t === '' ? [] : explode("\n", $t);
            $res['kept'] = count($holes);
            return $res;
        }
        $want = array_flip(array_map('strtoupper', $res['countries']));
        $keep = [4 => [], 6 => []];
        security_geo_each((int)$active['id'], function ($a, $b, $cc) use ($want, &$keep) {
            if (isset($want[$cc])) {
                $keep[strlen($a) === 4 ? 4 : 6][] = [$a, $b];
            }
            return true;
        });
        foreach (security_net_special_ranges() as $fam => $list) {
            foreach ($list as [$net, $bits]) {
                $keep[$fam][] = security_geo_cidr_range(inet_ntop(security_net_mask(inet_pton($net), $bits)) . '/' . $bits);
            }
        }
        foreach ($holes as $hcidr) {
            $r = security_geo_cidr_range($hcidr);
            $keep[strlen($r[0]) === 4 ? 4 : 6][] = $r;
        }
        $entries = array_merge(security_geo_complement($keep[4], 4), security_geo_complement($keep[6], 16));
        db()->prepare('INSERT INTO security_geo_cache (dataset_id, cache_key, entries, data, created_at) VALUES (?, ?, ?, ?, NOW())
                       ON DUPLICATE KEY UPDATE entries = VALUES(entries), data = VALUES(data), created_at = NOW()')
            ->execute([(int)$active['id'], $cacheKey, count($entries), gzcompress(implode("\n", $entries), 6)]);
        $res['entries'] = $entries;
        $res['kept'] = count($holes);
        return $res;
    }
}

// --- template builder ---------------------------------------------------------------------------------------------

if (!function_exists('security_geo_save_template')) {
    /**
     * Create or update the Security Center geographic restriction template (component key = geo_<n>). Requires
     * the administrator to confirm the business access requirements; never assigned automatically.
     */
    function security_geo_save_template(array $in, string $actor): array
    {
        if (empty($in['confirm_business'])) {
            return ['ok' => false, 'error' => 'confirm that the countries match the actual business access requirements'];
        }
        $purpose = trim((string)($in['purpose'] ?? ''));
        if ($purpose === '' || mb_strlen($purpose) > 200) {
            return ['ok' => false, 'error' => 'describe the business purpose (up to 200 characters)'];
        }
        $preset = (string)($in['preset'] ?? 'selected');
        $mode = $preset === 'custom' ? 'block' : 'allow';
        $countries = $preset === 'us' || $preset === 'us_ca' ? SECURITY_GEO_PRESETS[$preset]['countries']
            : array_values(array_filter(array_map('strtoupper', (array)($in['countries'] ?? [])), fn($c) => isset(SECURITY_GEO_COUNTRIES[$c])));
        $vpnOnly = !empty($in['vpn_only']);
        if (!$countries && !$vpnOnly) {
            return ['ok' => false, 'error' => 'select at least one country'];
        }
        $splitNets = fn($v) => array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', (string)$v, -1, PREG_SPLIT_NO_EMPTY) ?: [])));
        $ifs = array_values(array_filter(array_map('trim', explode(',', (string)($in['interfaces'] ?? 'wan'))), fn($i) => policy_valid_iface_key($i)));
        $ports = array_values(array_filter(array_map('trim', explode(',', (string)($in['ports'] ?? ''))), fn($p) => $p !== ''));
        $key = 'geo_' . substr(preg_replace('/[^a-z0-9_]/', '', strtolower((string)($in['service_key'] ?? 'main'))) ?: 'main', 0, 40);
        $comp = [
            'key' => $key, 'type' => 'geo_restriction',
            'name' => substr('OPNMGR_GEO_' . strtoupper(substr($key, 4)), 0, 31),
            'mode' => $mode, 'countries' => $countries,
            'direction' => $mode === 'block' && ($in['direction'] ?? '') === 'outbound' ? 'outbound' : 'inbound',
            'interfaces' => $ifs ?: ['wan'], 'ports' => $ports,
            'protocol' => $ports ? 'tcp/udp' : 'any',
            'monitor' => !empty($in['monitor']), 'log' => !empty($in['log']),
            'destinations' => $splitNets($in['destinations'] ?? ''), 'trusted_networks' => $splitNets($in['trusted_networks'] ?? ''),
            'vpn_only' => $vpnOnly,
            'update_hours' => '24', 'purpose' => $purpose,
            'owner' => mb_substr(trim((string)($in['owner'] ?? '')), 0, 100),
            'review_date' => preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)($in['review_date'] ?? '')) ? $in['review_date'] : '',
            'description' => 'Security Center GeoIP: ' . mb_substr($purpose, 0, 60),
        ];
        $v = policy_validate_content(['variables' => [], 'components' => [$comp]]);
        if (!$v['ok']) {
            return ['ok' => false, 'error' => implode('; ', $v['errors'])];
        }
        $name = trim((string)($in['template_name'] ?? 'Security Center: Geographic restrictions')) ?: 'Security Center: Geographic restrictions';
        $t = db()->prepare('SELECT id FROM policy_templates WHERE name = ?');
        $t->execute([$name]);
        $tid = (int)$t->fetchColumn();
        if (!$tid) {
            $r = policy_template_create($name, 'Created by the Security Center Geographic Restrictions page. Not assigned automatically.', ['variables' => [], 'components' => [$comp]]);
            if (!$r['ok']) {
                return ['ok' => false, 'error' => $r['error']];
            }
            audit_log('security.geo.template', ['object_type' => 'policy_template', 'object_id' => (string)$r['id'],
                'message' => "Geographic restriction template created: {$name}", 'metadata' => ['countries' => $countries, 'mode' => $mode, 'purpose' => $purpose]]);
            return ['ok' => true, 'template_id' => $r['id'], 'revision_id' => $r['revision_id']];
        }
        $d = db()->prepare('SELECT id FROM policy_template_revisions WHERE template_id = ? AND status = "draft"');
        $d->execute([$tid]);
        $draft = (int)$d->fetchColumn();
        if (!$draft) {
            $latest = db()->prepare('SELECT id FROM policy_template_revisions WHERE template_id = ? ORDER BY revision DESC LIMIT 1');
            $latest->execute([$tid]);
            $r = policy_revision_create_draft($tid, null, (int)$latest->fetchColumn() ?: null);
            if (!$r['ok']) {
                return ['ok' => false, 'error' => $r['error']];
            }
            $draft = (int)$r['id'];
        }
        $content = policy_revision_get($draft)['content_decoded'] ?? ['variables' => [], 'components' => []];
        $content['components'] = array_values(array_filter((array)$content['components'], fn($c) => ($c['key'] ?? '') !== $key));
        $content['components'][] = $comp;
        $u = policy_revision_update_draft($draft, $content, 'Updated from the Security Center Geographic Restrictions page');
        if (!$u['ok']) {
            return ['ok' => false, 'error' => implode('; ', $u['errors'])];
        }
        audit_log('security.geo.template', ['object_type' => 'policy_template', 'object_id' => (string)$tid,
            'message' => "Geographic restriction draft updated: {$name}", 'metadata' => ['countries' => $countries, 'mode' => $mode, 'purpose' => $purpose]]);
        return ['ok' => true, 'template_id' => $tid, 'revision_id' => $draft];
    }
}
