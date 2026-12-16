<?php
/**
 * Blocked-connection telemetry (3.107.0, roadmap seccenter.block_telemetry).
 *
 * Agent 1.9.0 reports, in its check-in "health.blocks", the block rules OPNManager manages (rules whose description
 * carries [opnmgr:tpl=N:obj=KEY]) with:
 *   rules    pf's cumulative packets and bytes per rule since the rule set was last loaded
 *   hits     logged blocks per rule in the filter-log lines read since the last check-in
 *   remotes  the remote addresses those rules blocked (top 100 per check-in): the source for inbound rules, the
 *            destination for outbound ("__out") rules
 *   ports    the destination ports inbound rules blocked (top 25)
 *
 * Counters become increases here: an increase is the new value minus the last one, or the new value itself when it
 * went down (pf resets counters when the rules are reloaded). The first report of a rule only sets the baseline, so
 * blocks from before OPNManager saw the rule are never attributed to today. Only rules with a marker are stored, so
 * nothing about other rules or passed traffic reaches the manager. Logged figures cover rules with logging on.
 */

if (!function_exists('security_block_ingest')) {
    /** Store one check-in's block telemetry. Returns the number of rules recorded. */
    function security_block_ingest(int $firewallId, array $b): int
    {
        $okKey = fn($v) => is_string($v) && preg_match('/^[a-z0-9_]{1,64}$/', $v) === 1;
        $okTpl = fn($v) => is_int($v) || (is_string($v) && ctype_digit($v));
        $int = fn($v, int $max) => max(0, min($max, (int)(is_numeric($v) ? $v : 0)));
        $day = date('Y-m-d');
        $now = date('Y-m-d H:i:s');
        db()->prepare('UPDATE firewalls SET block_telemetry_at = NOW() WHERE id = ?')->execute([$firewallId]);

        $n = 0;
        $prev = db()->prepare('SELECT raw_packets, raw_bytes FROM firewall_block_counters WHERE firewall_id = ? AND template_id = ? AND obj_key = ?');
        $setC = db()->prepare('INSERT INTO firewall_block_counters (firewall_id, template_id, obj_key, raw_packets, raw_bytes, updated_at) VALUES (?,?,?,?,?,?)
                               ON DUPLICATE KEY UPDATE raw_packets = VALUES(raw_packets), raw_bytes = VALUES(raw_bytes), updated_at = VALUES(updated_at)');
        $addD = db()->prepare('INSERT INTO firewall_block_daily (firewall_id, day, template_id, obj_key, packets, bytes, log_hits) VALUES (?,?,?,?,?,?,?)
                               ON DUPLICATE KEY UPDATE packets = packets + VALUES(packets), bytes = bytes + VALUES(bytes), log_hits = log_hits + VALUES(log_hits)');
        foreach (array_slice((array)($b['rules'] ?? []), 0, 200) as $r) {
            if (!is_array($r) || !$okTpl($r['tpl'] ?? null) || !$okKey($r['obj'] ?? null)) { continue; }
            $tpl = (int)$r['tpl'];
            $pk = $int($r['packets'] ?? 0, PHP_INT_MAX);
            $by = $int($r['bytes'] ?? 0, PHP_INT_MAX);
            $prev->execute([$firewallId, $tpl, $r['obj']]);
            $p = $prev->fetch(PDO::FETCH_ASSOC);
            $setC->execute([$firewallId, $tpl, $r['obj'], $pk, $by, $now]);
            if ($p === false) { $n++; continue; }   // first sight: baseline only
            $dp = $pk >= (int)$p['raw_packets'] ? $pk - (int)$p['raw_packets'] : $pk;
            $db = $by >= (int)$p['raw_bytes'] ? $by - (int)$p['raw_bytes'] : $by;
            if ($dp > 0 || $db > 0) { $addD->execute([$firewallId, $day, $tpl, $r['obj'], $dp, $db, 0]); }
            $n++;
        }
        foreach (array_slice((array)($b['hits'] ?? []), 0, 200) as $h) {
            if (!is_array($h) || !$okTpl($h['tpl'] ?? null) || !$okKey($h['obj'] ?? null)) { continue; }
            $hits = $int($h['hits'] ?? 0, 10000000);
            if ($hits > 0) { $addD->execute([$firewallId, $day, (int)$h['tpl'], $h['obj'], 0, 0, $hits]); }
        }
        $addS = db()->prepare('INSERT INTO firewall_block_sources (firewall_id, day, address, direction, template_id, obj_key, hits, last_seen_at) VALUES (?,?,?,?,?,?,?,?)
                               ON DUPLICATE KEY UPDATE hits = hits + VALUES(hits), last_seen_at = VALUES(last_seen_at)');
        foreach (array_slice((array)($b['remotes'] ?? []), 0, 100) as $s) {
            if (!is_array($s) || !$okTpl($s['tpl'] ?? null) || !$okKey($s['obj'] ?? null)) { continue; }
            $ip = filter_var((string)($s['address'] ?? ''), FILTER_VALIDATE_IP);
            $hits = $int($s['hits'] ?? 0, 10000000);
            if ($ip === false || $hits === 0) { continue; }
            $addS->execute([$firewallId, $day, inet_ntop(inet_pton($ip)), ($s['direction'] ?? 'in') === 'out' ? 'out' : 'in', (int)$s['tpl'], $s['obj'], $hits, $now]);
        }
        $addP = db()->prepare('INSERT INTO firewall_block_ports (firewall_id, day, proto, port, template_id, obj_key, hits) VALUES (?,?,?,?,?,?,?)
                               ON DUPLICATE KEY UPDATE hits = hits + VALUES(hits)');
        foreach (array_slice((array)($b['ports'] ?? []), 0, 25) as $p) {
            if (!is_array($p) || !$okTpl($p['tpl'] ?? null) || !$okKey($p['obj'] ?? null)) { continue; }
            $proto = strtolower((string)($p['proto'] ?? ''));
            $port = (int)($p['port'] ?? 0);
            $hits = $int($p['hits'] ?? 0, 10000000);
            if (!in_array($proto, ['tcp', 'udp'], true) || $port < 1 || $port > 65535 || $hits === 0) { continue; }
            $addP->execute([$firewallId, $day, $proto, $port, (int)$p['tpl'], $p['obj'], $hits]);
        }
        return $n;
    }

    /** Dashboard figures in three queries: firewalls reporting, packets blocked, and a top list (countries or ports). */
    function security_block_dashboard(array $firewallIds, int $days, string $top = '', int $limit = 10): array
    {
        $ids = array_values(array_unique(array_map('intval', $firewallIds)));
        $out = ['reporting' => 0, 'packets' => 0, 'top' => []];
        if (!$ids) { return $out; }
        $ph = implode(',', array_fill(0, count($ids), '?'));
        $from = date('Y-m-d', strtotime('-' . max(0, $days - 1) . ' days'));
        $q = db()->prepare("SELECT COUNT(*) FROM firewalls WHERE id IN ({$ph}) AND block_telemetry_at IS NOT NULL");
        $q->execute($ids);
        $out['reporting'] = (int)$q->fetchColumn();
        if (!$out['reporting']) { return $out; }
        $q = db()->prepare("SELECT COALESCE(SUM(packets), 0) FROM firewall_block_daily WHERE firewall_id IN ({$ph}) AND day >= ?");
        $q->execute(array_merge($ids, [$from]));
        $out['packets'] = (int)$q->fetchColumn();
        $limit = max(1, min(50, $limit));
        if ($top === 'countries') {
            $q = db()->prepare("SELECT country k, SUM(hits) v FROM firewall_block_sources WHERE firewall_id IN ({$ph}) AND day >= ? AND country IS NOT NULL AND country <> '--'
                                 GROUP BY country ORDER BY v DESC LIMIT {$limit}");
        } elseif ($top === 'ports') {
            $q = db()->prepare("SELECT CONCAT(proto, '/', port) k, SUM(hits) v FROM firewall_block_ports WHERE firewall_id IN ({$ph}) AND day >= ? GROUP BY proto, port ORDER BY v DESC LIMIT {$limit}");
        } else {
            return $out;
        }
        $q->execute(array_merge($ids, [$from]));
        $out['top'] = array_map(fn($r) => ['key' => (string)$r['k'], 'hits' => (int)$r['v']], $q->fetchAll(PDO::FETCH_ASSOC));
        return $out;
    }

    /**
     * What kind of protection a managed rule belongs to, from the newest template revision: ip_reputation,
     * geo_restriction, emergency_table, or 'rule' for other managed block rules.
     */
    function security_block_kinds(array $pairs): array
    {
        static $cache = [];
        $out = [];
        foreach ($pairs as [$tpl, $obj]) {
            $tpl = (int)$tpl;
            if (!isset($cache[$tpl])) {
                $q = db()->prepare("SELECT content FROM policy_template_revisions WHERE template_id = ? AND status IN ('published','archived') ORDER BY revision DESC LIMIT 1");
                $q->execute([$tpl]);
                $c = json_decode((string)$q->fetchColumn(), true);
                $cache[$tpl] = [];
                foreach ((array)($c['components'] ?? []) as $comp) { $cache[$tpl][(string)($comp['key'] ?? '')] = (string)($comp['type'] ?? ''); }
            }
            $origin = (string)preg_replace('/__[a-z0-9]+$/', '', (string)$obj);
            $type = $cache[$tpl][$origin] ?? ($cache[$tpl][$obj] ?? '');
            $out["{$tpl}|{$obj}"] = in_array($type, ['ip_reputation', 'geo_restriction', 'emergency_table'], true) ? $type : 'rule';
        }
        return $out;
    }

    function security_block_kind_labels(): array
    {
        return ['ip_reputation' => 'IP reputation', 'geo_restriction' => 'Geographic restriction', 'emergency_table' => 'Emergency blocks', 'rule' => 'Other managed block rules'];
    }

    /**
     * Blocked traffic for firewalls over a date range (inclusive days).
     * @return array{reporting:int[], not_reporting:int[], packets:int, log_hits:int, per_firewall:array<int,array{packets:int,log_hits:int,kinds:array}>,
     *               by_kind:array<string,int>, days:array<string,int>, remotes:list<array>, ports:list<array>, countries:array<string,int>, unique_remotes:int}
     */
    function security_block_summary(array $firewallIds, string $fromDay, string $toDay, int $top = 10, bool $withCountries = false): array
    {
        $ids = array_values(array_unique(array_map('intval', $firewallIds)));
        $out = ['reporting' => [], 'not_reporting' => [], 'packets' => 0, 'log_hits' => 0, 'per_firewall' => [], 'by_kind' => [], 'days' => [], 'remotes' => [], 'ports' => [], 'countries' => [], 'unique_remotes' => 0];
        if (!$ids) { return $out; }
        $ph = implode(',', array_fill(0, count($ids), '?'));
        $q = db()->prepare("SELECT id, block_telemetry_at FROM firewalls WHERE id IN ({$ph})");
        $q->execute($ids);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $r['block_telemetry_at'] ? $out['reporting'][] = (int)$r['id'] : $out['not_reporting'][] = (int)$r['id'];
        }
        $q = db()->prepare("SELECT firewall_id, day, template_id, obj_key, packets, log_hits FROM firewall_block_daily WHERE firewall_id IN ({$ph}) AND day BETWEEN ? AND ?");
        $q->execute(array_merge($ids, [$fromDay, $toDay]));
        $rows = $q->fetchAll(PDO::FETCH_ASSOC);
        $kinds = security_block_kinds(array_map(fn($r) => [$r['template_id'], $r['obj_key']], $rows));
        foreach ($rows as $r) {
            $f = (int)$r['firewall_id'];
            $k = $kinds["{$r['template_id']}|{$r['obj_key']}"] ?? 'rule';
            $pk = (int)$r['packets'];
            $out['packets'] += $pk;
            $out['log_hits'] += (int)$r['log_hits'];
            $out['per_firewall'][$f]['packets'] = ($out['per_firewall'][$f]['packets'] ?? 0) + $pk;
            $out['per_firewall'][$f]['log_hits'] = ($out['per_firewall'][$f]['log_hits'] ?? 0) + (int)$r['log_hits'];
            $out['per_firewall'][$f]['kinds'][$k] = ($out['per_firewall'][$f]['kinds'][$k] ?? 0) + $pk;
            $out['by_kind'][$k] = ($out['by_kind'][$k] ?? 0) + $pk;
            $out['days'][$r['day']] = ($out['days'][$r['day']] ?? 0) + $pk;
        }
        ksort($out['days']);
        $top = max(1, min(100, $top));
        $q = db()->prepare("SELECT address, direction, SUM(hits) hits, COUNT(DISTINCT firewall_id) firewalls, MAX(last_seen_at) last_seen, MAX(country) country
                              FROM firewall_block_sources WHERE firewall_id IN ({$ph}) AND day BETWEEN ? AND ? GROUP BY address, direction ORDER BY hits DESC LIMIT {$top}");
        $q->execute(array_merge($ids, [$fromDay, $toDay]));
        $out['remotes'] = array_map(fn($r) => ['address' => $r['address'], 'direction' => $r['direction'], 'hits' => (int)$r['hits'],
                                                'firewalls' => (int)$r['firewalls'], 'last_seen' => $r['last_seen'], 'country' => in_array($r['country'], [null, '--'], true) ? null : $r['country']],
                                    $q->fetchAll(PDO::FETCH_ASSOC));
        $out['countries'] = [];
        if ($withCountries) {
            $q = db()->prepare("SELECT country, SUM(hits) hits FROM firewall_block_sources WHERE firewall_id IN ({$ph}) AND day BETWEEN ? AND ?
                                   AND country IS NOT NULL AND country <> '--' GROUP BY country ORDER BY hits DESC LIMIT {$top}");
            $q->execute(array_merge($ids, [$fromDay, $toDay]));
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) { $out['countries'][$r['country']] = (int)$r['hits']; }
        }
        $q = db()->prepare("SELECT COUNT(DISTINCT address) FROM firewall_block_sources WHERE firewall_id IN ({$ph}) AND day BETWEEN ? AND ?");
        $q->execute(array_merge($ids, [$fromDay, $toDay]));
        $out['unique_remotes'] = (int)$q->fetchColumn();
        $q = db()->prepare("SELECT proto, port, SUM(hits) hits FROM firewall_block_ports WHERE firewall_id IN ({$ph}) AND day BETWEEN ? AND ? GROUP BY proto, port ORDER BY hits DESC LIMIT {$top}");
        $q->execute(array_merge($ids, [$fromDay, $toDay]));
        $out['ports'] = array_map(fn($r) => ['proto' => $r['proto'], 'port' => (int)$r['port'], 'hits' => (int)$r['hits'], 'service' => security_block_service((int)$r['port'])],
                                  $q->fetchAll(PDO::FETCH_ASSOC));
        return $out;
    }

    /**
     * Resolve many addresses to countries in one pass over the active DB-IP dataset (one binary search per range).
     * @return array<string,string> address => country code, for the addresses found
     */
    function security_block_countries_of(array $ips): array
    {
        require_once __DIR__ . '/geoip.php';
        $ds = security_geo_active();
        if (!$ds) { return []; }
        $byLen = [];
        foreach (array_unique($ips) as $ip) {
            $bin = @inet_pton((string)$ip);
            if ($bin !== false) { $byLen[strlen($bin)][$bin] = (string)$ip; }
        }
        $sorted = [];
        foreach ($byLen as $len => $m) { ksort($m, SORT_STRING); $sorted[$len] = [array_keys($m), array_values($m)]; }
        $out = [];
        security_geo_each((int)$ds['id'], function ($a, $b, $cc) use ($sorted, &$out) {
            if (!isset($sorted[strlen($a)])) { return true; }
            [$bins, $names] = $sorted[strlen($a)];
            $lo = 0; $hi = count($bins);
            while ($lo < $hi) { $mid = ($lo + $hi) >> 1; if (strcmp($bins[$mid], $a) < 0) { $lo = $mid + 1; } else { $hi = $mid; } }
            for ($i = $lo; $i < count($bins) && strcmp($bins[$i], $b) <= 0; $i++) { $out[$names[$i]] = (string)$cc; }
            return true;
        });
        return $out;
    }

    /** Fill in countries of blocked addresses that have none yet (cron). Returns the number of addresses resolved. */
    function security_block_enrich_countries(int $limit = 5000): int
    {
        require_once __DIR__ . '/geoip.php';
        if (!security_geo_active()) { return 0; }
        $q = db()->prepare('SELECT DISTINCT address FROM firewall_block_sources WHERE country IS NULL LIMIT ' . max(1, min(20000, $limit)));
        $q->execute();
        $ips = $q->fetchAll(PDO::FETCH_COLUMN);
        if (!$ips) { return 0; }
        $found = security_block_countries_of($ips);
        $u = db()->prepare('UPDATE firewall_block_sources SET country = ? WHERE address = ? AND country IS NULL');
        foreach ($ips as $ip) { $u->execute([substr($found[$ip] ?? '--', 0, 2), $ip]); }
        return count($found);
    }

    /** Common service name for a port (display only). */
    function security_block_service(int $port): string
    {
        return [21 => 'FTP', 22 => 'SSH', 23 => 'Telnet', 25 => 'SMTP', 53 => 'DNS', 80 => 'HTTP', 110 => 'POP3', 123 => 'NTP', 135 => 'RPC', 139 => 'NetBIOS',
                143 => 'IMAP', 161 => 'SNMP', 443 => 'HTTPS', 445 => 'SMB', 1433 => 'MS SQL', 1723 => 'PPTP', 3306 => 'MySQL', 3389 => 'RDP', 5060 => 'SIP',
                5432 => 'PostgreSQL', 5900 => 'VNC', 8080 => 'HTTP (alt)', 8443 => 'HTTPS (alt)'][$port] ?? '';
    }
}
