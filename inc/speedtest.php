<?php
/**
 * OPNMGR WAN bandwidth tests (iperf3 run by the agent on the firewall).
 *
 * What a result means: throughput between the firewall and one iperf3 server,
 * over that path, at that moment. It is bounded by the server, the path and
 * the per-stream TCP window, not only by the circuit. Before 3.79.2 every test
 * ran 4 streams for 8 s against a distant public server, which plateaued near
 * 1.6 Gbps on a 10 Gbps link, and a failed upload leg was stored as 0 Mbps.
 *
 *   speedtest_config($fw)        settings + per-firewall overrides
 *   speedtest_command_for($fw, ?site)   the queued command text, version-gated; Ookla: chosen site, else the next
 *                                       selected site (rotation), else the pinned server
 *   speedtest_ingest(...)        store a result honestly (NULL = not measured)
 *
 * @since 3.79.2
 */

const SPEEDTEST_ARGS_MIN_AGENT = '1.8.1';
const SPEEDTEST_OOKLA_MIN_AGENT = '1.8.2';
// 3.143.1: the pfSense agent handles "run_speedtest ..." (Ookla, iperf3, the same arguments) from 1.0.6. Before that it
// ran the word as a shell command, which failed and was reported as completed.
const SPEEDTEST_PFSENSE_MIN_AGENT = '1.0.6';
const SPEEDTEST_OOKLA_TERMS_URLS = [
    'EULA'    => 'https://www.speedtest.net/about/eula',
    'Terms'   => 'https://www.speedtest.net/about/terms',
    'Privacy' => 'https://www.speedtest.net/about/privacy',
];

if (!function_exists('speedtest_ookla_terms')) {
    /** Recorded acceptance of Ookla's terms for this installation, or null. */
    function speedtest_ookla_terms(): ?array {
        $at = speedtest_setting('speedtest_ookla_terms_accepted_at', '');
        return $at === '' ? null : ['at' => $at, 'by' => speedtest_setting('speedtest_ookla_terms_accepted_by', '')];
    }
}

if (!function_exists('speedtest_ookla_accept_terms')) {
    /** Record (or withdraw) acceptance. Admin-only at the call site; audited. */
    function speedtest_ookla_accept_terms(bool $accept): void {
        $put = db()->prepare("INSERT INTO settings (`name`,`value`) VALUES (?,?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)");
        $put->execute(['speedtest_ookla_terms_accepted_at', $accept ? date('Y-m-d H:i:s') : '']);
        $put->execute(['speedtest_ookla_terms_accepted_by', $accept ? (string)($_SESSION['username'] ?? 'cli') : '']);
        if (function_exists('audit_log')) {
            audit_log('speedtest.ookla.terms', [
                'message'  => $accept
                    ? "Accepted Ookla's EULA/Terms/Privacy Policy for this installation and confirmed the use is permitted"
                    : 'Withdrew acceptance of Ookla terms; Ookla tests disabled',
                'metadata' => ['urls' => SPEEDTEST_OOKLA_TERMS_URLS],
            ]);
        }
    }
}

if (!function_exists('speedtest_setting')) {
    function speedtest_setting(string $name, string $default): string {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute([$name]);
            $v = $s->fetchColumn();
            return ($v === false || $v === null || $v === '') ? $default : (string)$v;
        } catch (Throwable $e) {
            return $default;
        }
    }
}

if (!function_exists('speedtest_valid_server')) {
    /** host or host:port; hostnames and IPv4 literals only. */
    function speedtest_valid_server(string $entry): bool {
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}(:\d{1,5})?$/D', $entry) === 1;
    }
}

if (!function_exists('speedtest_config')) {
    /**
     * @return array{engine:string, engine_effective:string, ookla_server_id:?int, servers:string[], streams:int, duration:int, link_down:?int, link_up:?int}
     */
    function speedtest_config(array $fw): array {
        $servers = trim((string)($fw['speedtest_server'] ?? ''));
        if ($servers === '') {
            $servers = speedtest_setting('speedtest_iperf_servers',
                'iperf.he.net,bouygues.iperf.fr,speedtest.wtnet.de,iperf.par2.as49434.net');
        }
        $list = array_values(array_filter(array_map('trim', explode(',', $servers)), 'speedtest_valid_server'));
        $streams = (int)($fw['speedtest_streams'] ?? 0) ?: (int)speedtest_setting('speedtest_streams', '16');
        $duration = (int)speedtest_setting('speedtest_duration', '10');
        $engine = ($fw['speedtest_engine'] ?? '') === 'ookla' ? 'ookla' : 'iperf3';
        return [
            'engine'    => $engine,
            // Effective engine: Ookla only while terms are recorded.
            'engine_effective' => ($engine === 'ookla' && speedtest_ookla_terms() !== null) ? 'ookla' : 'iperf3',
            'ookla_server_id' => isset($fw['speedtest_ookla_server_id']) && (int)$fw['speedtest_ookla_server_id'] > 0
                ? (int)$fw['speedtest_ookla_server_id'] : null,
            'servers'   => array_slice($list, 0, 8),
            'streams'   => max(1, min(128, $streams)),
            'duration'  => max(5, min(60, $duration)),
            'link_down' => isset($fw['wan_link_down_mbps']) && (int)$fw['wan_link_down_mbps'] > 0 ? (int)$fw['wan_link_down_mbps'] : null,
            'link_up'   => isset($fw['wan_link_up_mbps']) && (int)$fw['wan_link_up_mbps'] > 0 ? (int)$fw['wan_link_up_mbps'] : null,
        ];
    }
}

if (!function_exists('speedtest_command_for')) {
    /**
     * Command text for a firewall. Agents before 1.8.1 only understand the bare
     * word (anything else would be run as a shell command and fail), so they
     * get it unchanged until they update.
     */
    function speedtest_command_for(array $fw, ?int $siteServerId = null): string {
        $v = preg_replace('/[^0-9.]/', '', (string)($fw['agent_version'] ?? ''));
        if (($fw['agent_flavor'] ?? 'opnsense-plugin') === 'pfsense-agent') {
            if ($v === '' || version_compare($v, SPEEDTEST_PFSENSE_MIN_AGENT, '<')) {
                return 'run_speedtest';
            }
            $v = SPEEDTEST_OOKLA_MIN_AGENT;   // 1.0.6 understands what OPNsense agent 1.8.2 does
        }
        if ($v === '' || version_compare($v, SPEEDTEST_ARGS_MIN_AGENT, '<')) {
            return 'run_speedtest';
        }
        $c = speedtest_config($fw);
        // Ookla only for agents that have the engine; older ones keep iperf3.
        if ($c['engine_effective'] === 'ookla' && version_compare($v, SPEEDTEST_OOKLA_MIN_AGENT, '>=')) {
            // 3.109.0: an explicitly chosen site, else the next selected site (rotation), else the pinned server.
            $server = $siteServerId;
            if ($server === null && !empty($fw['id'])) {
                try { $server = speedtest_next_site((int)$fw['id']); } catch (Throwable $e) { $server = null; }   // before migration 0054
            }
            if ($server !== null && !empty($fw['id'])) {
                speedtest_mark_site_used((int)$fw['id'], $server);
            }
            $server ??= $c['ookla_server_id'];
            return 'run_speedtest engine=ookla' . ($server ? ' ookla_server=' . (int)$server : '');
        }
        $parts = ['run_speedtest'];
        if ($c['servers']) {
            $parts[] = 'servers=' . implode(',', $c['servers']);
        }
        $parts[] = 'streams=' . $c['streams'];
        $parts[] = 'duration=' . $c['duration'];
        return implode(' ', $parts);
    }
}

if (!function_exists('speedtest_agent_supported')) {
    /** Whether the firewall's agent runs speed tests: every OPNsense agent; the pfSense agent from 1.0.6 (3.143.1). */
    function speedtest_agent_supported(array $fw): bool {
        if (($fw['agent_flavor'] ?? 'opnsense-plugin') !== 'pfsense-agent') {
            return true;
        }
        $v = preg_replace('/[^0-9.]/', '', (string)($fw['agent_version'] ?? ''));
        return $v !== '' && version_compare($v, SPEEDTEST_PFSENSE_MIN_AGENT, '>=');
    }
}

if (!function_exists('speedtest_is_command')) {
    function speedtest_is_command(?string $command): bool {
        $c = (string)$command;
        return $c === 'run_speedtest' || str_starts_with($c, 'run_speedtest ');
    }
}

if (!function_exists('speedtest_num')) {
    /** A positive number, or null. 0 is "did not measure", never a speed. */
    function speedtest_num($v, float $max): ?float {
        if (!is_numeric($v)) {
            return null;
        }
        $f = (float)$v;
        return ($f > 0 && $f <= $max) ? $f : null;
    }
}

if (!function_exists('speedtest_ingest')) {
    /**
     * Store a speedtest result from a completed command.
     *
     * Completes the 'running' row api/run_bandwidth_test.php created for this
     * command when there is one (it used to stay 'running' forever while a
     * second row was inserted), otherwise inserts. Scheduled runs are labelled
     * scheduled: the queueing row has no user.
     *
     * @return int|null bandwidth_tests id
     */
    function speedtest_ingest(int $firewallId, array $data, array $commandRow): ?int {
        $type = empty($commandRow['queued_by_user_id']) && stripos((string)($commandRow['description'] ?? ''), 'scheduled') !== false
            ? 'scheduled' : 'manual';
        $failed = isset($data['error']) || speedtest_num($data['download_mbps'] ?? null, 400000) === null;
        $err = $failed ? substr((string)($data['error'] ?? 'no download measurement'), 0, 500)
                       : (isset($data['upload_error']) && $data['upload_error'] !== null ? substr((string)$data['upload_error'], 0, 500) : null);

        $cols = [
            'test_type'          => $type,
            'test_status'        => $failed ? 'failed' : 'completed',
            'download_speed'     => $failed ? null : speedtest_num($data['download_mbps'] ?? null, 400000),
            'upload_speed'       => $failed ? null : speedtest_num($data['upload_mbps'] ?? null, 400000),
            'latency'            => speedtest_num($data['ping_ms'] ?? null, 10000),
            'test_server'        => isset($data['server']) ? substr((string)$data['server'], 0, 255) : null,
            'test_duration'      => isset($data['duration_s']) && is_numeric($data['duration_s']) ? max(0, min(3600, (int)$data['duration_s'])) : null,
            'streams'            => isset($data['streams']) && is_numeric($data['streams']) ? max(1, min(128, (int)$data['streams'])) : null,
            'iperf_version'      => isset($data['iperf_version']) ? substr(preg_replace('/[^0-9.]/', '', (string)$data['iperf_version']), 0, 16) : null,
            // Summed across threads by iperf3 (625 on a 32-stream run), so
            // only clamped to the column, never to 100.
            'local_cpu_percent'  => isset($data['local_cpu_percent']) && is_numeric($data['local_cpu_percent']) ? max(0, min(65535, (int)$data['local_cpu_percent'])) : null,
            'remote_cpu_percent' => isset($data['remote_cpu_percent']) && is_numeric($data['remote_cpu_percent']) ? max(0, min(65535, (int)$data['remote_cpu_percent'])) : null,
            'error_message'      => $err,
            'command_id'         => isset($commandRow['id']) ? (int)$commandRow['id'] : null,
            'engine'             => ($data['engine'] ?? 'iperf3') === 'ookla' ? 'ookla' : 'iperf3',
            'jitter_ms'          => speedtest_num($data['jitter_ms'] ?? null, 100000),
            'packet_loss'        => isset($data['packet_loss']) && is_numeric($data['packet_loss'])
                                    ? max(0.0, min(100.0, (float)$data['packet_loss'])) : null,
            // Only Ookla's own result pages.
            'result_url'         => (isset($data['result_url']) && preg_match('#^https://www\.speedtest\.net/result/[A-Za-z0-9/._-]{1,200}$#D', (string)$data['result_url']))
                                    ? (string)$data['result_url'] : null,
        ];

        // A 'running' row queued for this exact command (run_bandwidth_test.php
        // puts "(ID: n)" in the description).
        $runningId = null;
        if (preg_match('/\(ID: (\d+)\)/', (string)($commandRow['description'] ?? ''), $m)) {
            $s = db()->prepare("SELECT id FROM bandwidth_tests WHERE id = ? AND firewall_id = ? AND test_status = 'running'");
            $s->execute([(int)$m[1], $firewallId]);
            $runningId = $s->fetchColumn() ?: null;
        }

        if ($runningId) {
            $set = implode(', ', array_map(fn($k) => "`$k` = ?", array_keys($cols)));
            db()->prepare("UPDATE bandwidth_tests SET $set, tested_at = NOW() WHERE id = ?")
                ->execute([...array_values($cols), $runningId]);
            return (int)$runningId;
        }
        $names = implode(', ', array_map(fn($k) => "`$k`", array_keys($cols)));
        $ph = implode(', ', array_fill(0, count($cols), '?'));
        db()->prepare("INSERT INTO bandwidth_tests (firewall_id, $names, tested_at) VALUES (?, $ph, NOW())")
            ->execute([$firewallId, ...array_values($cols)]);
        return (int)db()->lastInsertId();
    }
}

if (!function_exists('speedtest_parse_server_list')) {
    /**
     * Parse `speedtest -L -f json` (the speedtest_servers action, 3.108.1) into id, sponsor, location, host.
     * Output is from the firewall, so only scalar fields are taken and every value is bounded.
     *
     * @return array{ok:bool, error:string, servers:array<int,array{id:int,name:string,location:string,country:string,host:string}>}
     */
    function speedtest_parse_server_list(?string $out): array {
        $out = (string)$out;
        $json = null;
        if (($i = strpos($out, '{')) !== false) {
            $json = json_decode(substr($out, $i, (int)strrpos($out, '}') - $i + 1), true);
        }
        if (!is_array($json)) {
            return ['ok' => false, 'error' => 'The firewall did not return a server list.', 'servers' => []];
        }
        if (($json['error'] ?? '') === 'not_installed') {
            return ['ok' => false, 'error' => 'The Ookla CLI is not on this firewall yet. Select the Ookla engine, save, and run one test; then list servers.', 'servers' => []];
        }
        $cut = fn($v, int $n) => mb_substr(trim((string)(is_scalar($v) ? $v : '')), 0, $n);
        $servers = [];
        foreach ((array)($json['servers'] ?? []) as $s) {
            if (!is_array($s) || !isset($s['id']) || !ctype_digit((string)$s['id']) || (int)$s['id'] > 9999999) {
                continue;
            }
            $servers[] = ['id' => (int)$s['id'], 'name' => $cut($s['name'] ?? '', 80), 'location' => $cut($s['location'] ?? '', 80),
                          'country' => $cut($s['country'] ?? '', 40), 'host' => $cut($s['host'] ?? '', 120)];
        }
        return $servers ? ['ok' => true, 'error' => '', 'servers' => array_slice($servers, 0, 50)]
                        : ['ok' => false, 'error' => 'The firewall returned no servers.', 'servers' => []];
    }
}

// --- Test sites per firewall (3.109.0, migration 0054) ----------------------------------------------------------

if (!function_exists('speedtest_sites_save_discovered')) {
    /** Store the servers a firewall reported (speedtest_servers action); existing rows keep their selection. */
    function speedtest_sites_save_discovered(int $firewallId, array $servers): int {
        $q = db()->prepare('INSERT INTO firewall_speedtest_sites (firewall_id, engine, server_id, name, location, country, host, discovered_at)
                            VALUES (?, "ookla", ?, ?, ?, ?, ?, NOW())
                            ON DUPLICATE KEY UPDATE name = VALUES(name), location = VALUES(location), country = VALUES(country),
                                                    host = VALUES(host), discovered_at = NOW()');
        $n = 0;
        foreach ($servers as $s) {
            if (!isset($s['id']) || (int)$s['id'] <= 0 || (int)$s['id'] > 9999999) { continue; }
            $q->execute([$firewallId, (int)$s['id'], mb_substr((string)($s['name'] ?? ''), 0, 80), mb_substr((string)($s['location'] ?? ''), 0, 80),
                         mb_substr((string)($s['country'] ?? ''), 0, 40), mb_substr((string)($s['host'] ?? ''), 0, 120)]);
            $n++;
        }
        return $n;
    }
}

if (!function_exists('speedtest_sites')) {
    /**
     * A firewall's known test sites with the latest completed result measured against each (Ookla results record the
     * server as "... #<id>"), selected first.
     */
    function speedtest_sites(int $firewallId): array {
        $s = db()->prepare('SELECT server_id, name, location, country, host, selected, last_used_at, discovered_at
                            FROM firewall_speedtest_sites WHERE firewall_id = ? AND engine = "ookla" ORDER BY selected DESC, name, server_id');
        $s->execute([$firewallId]);
        $sites = $s->fetchAll(PDO::FETCH_ASSOC);
        $r = db()->prepare('SELECT test_server, download_speed, upload_speed, latency, tested_at FROM bandwidth_tests
                            WHERE firewall_id = ? AND engine = "ookla" AND test_status = "completed" AND test_server LIKE "%#%"
                            ORDER BY id DESC LIMIT 500');
        $r->execute([$firewallId]);
        $latest = [];
        foreach ($r->fetchAll(PDO::FETCH_ASSOC) as $t) {
            if (preg_match('/#(\d+)\s*$/', (string)$t['test_server'], $m) && !isset($latest[(int)$m[1]])) {
                $latest[(int)$m[1]] = ['down' => (float)$t['download_speed'], 'up' => (float)$t['upload_speed'],
                                       'latency' => $t['latency'] !== null ? (float)$t['latency'] : null, 'at' => $t['tested_at']];
            }
        }
        foreach ($sites as &$site) {
            $site['server_id'] = (int)$site['server_id'];
            $site['selected'] = (bool)$site['selected'];
            $site['last'] = $latest[$site['server_id']] ?? null;
        }
        return $sites;
    }
}

if (!function_exists('speedtest_sites_set_selected')) {
    /** Select exactly these known sites for a firewall. @return int how many are selected */
    function speedtest_sites_set_selected(int $firewallId, array $serverIds): int {
        $ids = array_values(array_unique(array_filter(array_map('intval', $serverIds), fn($i) => $i > 0 && $i <= 9999999)));
        db()->prepare('UPDATE firewall_speedtest_sites SET selected = 0 WHERE firewall_id = ?')->execute([$firewallId]);
        if (!$ids) { return 0; }
        $ph = implode(',', array_fill(0, count($ids), '?'));
        $u = db()->prepare("UPDATE firewall_speedtest_sites SET selected = 1 WHERE firewall_id = ? AND server_id IN ({$ph})");
        $u->execute(array_merge([$firewallId], $ids));
        return $u->rowCount();
    }
}

if (!function_exists('speedtest_site_known')) {
    function speedtest_site_known(int $firewallId, int $serverId): bool {
        $s = db()->prepare('SELECT 1 FROM firewall_speedtest_sites WHERE firewall_id = ? AND engine = "ookla" AND server_id = ?');
        $s->execute([$firewallId, $serverId]);
        return (bool)$s->fetchColumn();
    }
}

if (!function_exists('speedtest_next_site')) {
    /** The selected site to test next (least recently used, then lowest id), or null when none is selected. */
    function speedtest_next_site(int $firewallId): ?int {
        $s = db()->prepare('SELECT server_id FROM firewall_speedtest_sites WHERE firewall_id = ? AND engine = "ookla" AND selected = 1
                            ORDER BY last_used_at IS NOT NULL, last_used_at, server_id LIMIT 1');
        $s->execute([$firewallId]);
        $v = $s->fetchColumn();
        return $v === false ? null : (int)$v;
    }
}

if (!function_exists('speedtest_mark_site_used')) {
    function speedtest_mark_site_used(int $firewallId, int $serverId): void {
        db()->prepare('UPDATE firewall_speedtest_sites SET last_used_at = NOW() WHERE firewall_id = ? AND engine = "ookla" AND server_id = ?')
            ->execute([$firewallId, $serverId]);
    }
}

if (!function_exists('speedtest_queue')) {
    /**
     * Queue a speed test through the shared command queue (3.110.2, roadmap security.direct_queue_writes): action
     * speedtest_run, platform gate and audit, instead of a direct insert. "run_speedtest ..." is a word the agent handles
     * itself, not shell. $site: an Ookla server id (test sites); null for the rotation or pinned server.
     *
     * @return array{ok:bool, error:string, command_id:int}
     */
    function speedtest_queue(int $firewallId, string $description, ?int $site = null): array {
        require_once __DIR__ . '/agent_commands.php';
        $fw = platform_firewall($firewallId);
        if (!$fw) {
            return ['ok' => false, 'error' => 'Firewall not found', 'command_id' => 0];
        }
        if (!speedtest_agent_supported($fw)) {
            return ['ok' => false, 'error' => 'Speed tests need pfSense agent ' . SPEEDTEST_PFSENSE_MIN_AGENT . ' or later on this firewall', 'command_id' => 0];
        }
        // 3.150.0: a firewall linked to a circuit is tested only with consent, inside its window, under its concurrency
        // limit and monthly budget (inc/circuits/test_gate.php). Every scheduled and on-demand path comes through here.
        require_once __DIR__ . '/circuits/test_gate.php';
        $gate = circuit_test_gate($firewallId, null, speedtest_config($fw)['duration']);
        if (!$gate['allowed']) {
            return ['ok' => false, 'error' => $gate['reason'], 'command_id' => 0];
        }
        $q =queue_firewall_command($firewallId, speedtest_command_for($fw, $site), $description,
            ['is_raw' => false, 'action' => 'speedtest_run', 'risk' => 'LOW', 'command_type' => 'speedtest',
             'parameters' => $site !== null ? ['ookla_server' => $site] : []]);
        return ['ok' => $q['ok'], 'error' => $q['error'], 'command_id' => (int)$q['command_id']];
    }
}
