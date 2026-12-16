<?php
/**
 * OPNMGR Firewall Health
 *
 * Ingests and queries the OPNsense-specific health an agent reports:
 * gateways, VPN tunnels, CARP/HA state, services and certificates.
 *
 * Ingestion rules that matter:
 *
 *  - Every value is validated and clamped before it is stored. An agent is a
 *    remote machine reporting into the management server, so its payload is
 *    treated as untrusted input even though the agent authenticated.
 *  - Only objects the agent actually reported are kept. A service that is not
 *    installed on a firewall does not appear for it, rather than showing as
 *    "stopped" and generating a permanent false alarm.
 *  - Status transitions are recorded before the current-state row is replaced,
 *    which is what makes flapping visible.
 *  - Certificates are metadata only. Nothing here accepts or stores key
 *    material, and the agent does not send it.
 *
 * @since 3.13.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/scope.php';

if (!function_exists('health_clamp_float')) {
    /**
     * Coerce a reported number into a sane range, or null.
     *
     * Accepts unit-suffixed strings such as "12.4 ms" and "0.0 %". OPNsense
     * reports gateway delay and loss that way, and while the bundled collector
     * strips the units, an older or third-party agent may not - and silently
     * storing NULL for every latency reading is a worse failure than parsing
     * leniently here.
     */
    function health_clamp_float($value, float $min, float $max): ?float {
        if ($value === null || $value === '' || is_array($value)) {
            return null;
        }

        if (!is_numeric($value)) {
            if (!is_string($value) || !preg_match('/-?\d+(\.\d+)?/', $value, $m)) {
                return null;
            }
            $value = $m[0];
        }

        $f = (float)$value;
        if (is_nan($f) || is_infinite($f)) {
            return null;
        }
        return max($min, min($max, $f));
    }
}

if (!function_exists('health_clean_string')) {
    /**
     * Trim and bound a reported string.
     */
    function health_clean_string($value, int $max = 255): ?string {
        if ($value === null || !is_scalar($value)) {
            return null;
        }
        $s = trim((string)$value);
        if ($s === '') {
            return null;
        }
        // Strip control characters so a hostile value cannot corrupt log output.
        $s = preg_replace('/[\x00-\x1F\x7F]/u', '', $s);
        return mb_substr($s, 0, $max);
    }
}

if (!function_exists('health_parse_timestamp')) {
    /**
     * Accept a unix timestamp or a parseable date, reject anything absurd.
     */
    function health_parse_timestamp($value): ?string {
        if ($value === null || $value === '' || $value === 0 || $value === '0') {
            return null;
        }
        if (is_numeric($value)) {
            $ts = (int)$value;
        } else {
            $ts = strtotime((string)$value);
            if ($ts === false) {
                return null;
            }
        }
        // Ignore values outside a plausible window; a firewall with a broken
        // clock should not write a year-2106 handshake into the database.
        if ($ts < 946684800 || $ts > time() + 86400 * 365) {
            return null;
        }
        return date('Y-m-d H:i:s', $ts);
    }
}

// ---------------------------------------------------------------------------
// Ingestion
// ---------------------------------------------------------------------------

if (!function_exists('health_ingest')) {
    /**
     * Store a health payload reported by an authenticated agent.
     *
     * Each section is optional; an agent that only knows how to report some of
     * them updates only those. A section present but empty means "none of these
     * exist here", which is different from absent.
     *
     * @param int   $firewallId Authenticated firewall
     * @param array $health     'gateways', 'vpn', 'carp', 'services', 'certificates'
     * @return array<string,int> Rows stored per section
     */
    function health_ingest(int $firewallId, array $health): array {
        $stored = [];

        if (array_key_exists('gateways', $health) && is_array($health['gateways'])) {
            $stored['gateways'] = health_ingest_gateways($firewallId, $health['gateways']);
        }
        if (array_key_exists('vpn', $health) && is_array($health['vpn'])) {
            $stored['vpn'] = health_ingest_vpn($firewallId, $health['vpn']);
        }
        if (array_key_exists('carp', $health) && is_array($health['carp'])) {
            $stored['carp'] = health_ingest_carp($firewallId, $health['carp']);
        }
        if (array_key_exists('services', $health) && is_array($health['services'])) {
            $stored['services'] = health_ingest_services($firewallId, $health['services']);
        }
        if (array_key_exists('certificates', $health) && is_array($health['certificates'])) {
            $stored['certificates'] = health_ingest_certificates($firewallId, $health['certificates']);
        }
        // Agent 1.9.0: blocked-connection telemetry for OPNManager-managed block rules (inc/security/telemetry.php).
        if (array_key_exists('blocks', $health) && is_array($health['blocks'])) {
            require_once __DIR__ . '/security/telemetry.php';
            try {
                $stored['blocks'] = security_block_ingest($firewallId, $health['blocks']);
            } catch (Throwable $e) {
                error_log('OPNMGR: block telemetry for firewall #' . $firewallId . ' not stored: ' . $e->getMessage());
            }
        }
        // Agent 1.9.3: CPU utilisation, resolver health, package updates (roadmap ui.dashboard_telemetry, migration 0056).
        foreach (['cpu' => 'health_ingest_cpu', 'dns' => 'health_ingest_dns', 'packages' => 'health_ingest_packages'] as $k => $fn) {
            if (array_key_exists($k, $health) && is_array($health[$k])) {
                try {
                    $stored[$k] = $fn($firewallId, $health[$k]);
                } catch (Throwable $e) {
                    error_log("OPNMGR: {$k} telemetry for firewall #{$firewallId} not stored: " . $e->getMessage());
                }
            }
        }

        // Agent 1.9.4: vulnerable packages from pkg audit (roadmap secmon.firewall_cve, migration 0067).
        if (array_key_exists('vulns', $health) && is_array($health['vulns'])) {
            require_once __DIR__ . '/firewall_vulns.php';
            try {
                $stored['vulns'] = health_ingest_vulns($firewallId, $health['vulns']);
            } catch (Throwable $e) {
                error_log("OPNMGR: package audit for firewall #{$firewallId} not stored: " . $e->getMessage());
            }
        }

        // Agent 1.9.6: the kernel routing table, IPv4 and IPv6 (roadmap vpn.ipv6_routes, migration 0070).
        if (array_key_exists('routes', $health) && is_array($health['routes'])) {
            require_once __DIR__ . '/vpn/routes_live.php';
            try {
                $stored['routes'] = health_ingest_routes($firewallId, $health['routes']);
            } catch (Throwable $e) {
                error_log("OPNMGR: routing table for firewall #{$firewallId} not stored: " . $e->getMessage());
            }
        }

        return $stored;
    }
}

if (!function_exists('health_ingest_cpu')) {
    /** CPU utilisation since the previous check-in; also written to the newest system-stats row of the last 5 minutes. */
    function health_ingest_cpu(int $firewallId, array $cpu): int {
        $pct = health_clamp_float($cpu['percent'] ?? null, 0, 100);
        if ($pct === null) {
            return 0;
        }
        $cores = isset($cpu['cores']) && is_numeric($cpu['cores']) ? max(1, min(4096, (int)$cpu['cores'])) : null;
        db()->prepare('UPDATE firewalls SET cpu_percent = ?, cpu_cores = ?, cpu_at = NOW() WHERE id = ?')->execute([$pct, $cores, $firewallId]);
        db()->prepare('UPDATE firewall_system_stats SET cpu_percent = ? WHERE firewall_id = ? AND recorded_at > NOW() - INTERVAL 5 MINUTE
                       ORDER BY recorded_at DESC LIMIT 1')->execute([$pct, $firewallId]);
        return 1;
    }
}

if (!function_exists('health_ingest_dns')) {
    /** Whether the firewall's own resolver answered; failing_since marks when it started failing. */
    function health_ingest_dns(int $firewallId, array $dns): int {
        $ok = !empty($dns['ok']);
        $ms = health_clamp_float($dns['ms'] ?? null, 0, 600000);
        $checks = [];
        foreach (array_slice((array)($dns['checks'] ?? []), 0, 5) as $c) {
            if (!is_array($c)) { continue; }
            $checks[] = ['name' => health_clean_string($c['name'] ?? null, 120) ?? '', 'rcode' => health_clean_string($c['rcode'] ?? null, 16),
                         'ms' => health_clamp_float($c['ms'] ?? null, 0, 600000), 'ok' => !empty($c['ok'])];
        }
        db()->prepare('INSERT INTO firewall_dns_health (firewall_id, ok, response_ms, checks, failing_since, checked_at)
                       VALUES (?, ?, ?, ?, IF(? = 1, NULL, NOW()), NOW())
                       ON DUPLICATE KEY UPDATE failing_since = IF(VALUES(ok) = 1, NULL, COALESCE(failing_since, NOW())),
                           ok = VALUES(ok), response_ms = VALUES(response_ms), checks = VALUES(checks), checked_at = NOW()')
            ->execute([$firewallId, $ok ? 1 : 0, $ms !== null ? (int)round($ms) : null, json_encode($checks), $ok ? 1 : 0]);
        return 1;
    }
}

if (!function_exists('health_ingest_packages')) {
    /** The packages with updates, replacing the previous list (the agent refreshes it at most every six hours). */
    function health_ingest_packages(int $firewallId, array $pkg): int {
        $rows = [];
        foreach (array_slice((array)($pkg['packages'] ?? []), 0, 300) as $p) {
            $name = is_array($p) ? health_clean_string($p['name'] ?? null, 80) : null;
            if ($name === null || !preg_match('/^[A-Za-z0-9_.+@-]+$/', $name)) { continue; }
            $rows[$name] = [health_clean_string($p['from'] ?? null, 40) ?? '', health_clean_string($p['to'] ?? null, 40) ?? ''];
        }
        $checked = isset($pkg['checked_at']) && is_numeric($pkg['checked_at']) ? date('Y-m-d H:i:s', (int)$pkg['checked_at']) : date('Y-m-d H:i:s');
        $pdo = db();
        $pdo->prepare('DELETE FROM firewall_package_updates WHERE firewall_id = ?')->execute([$firewallId]);
        $ins = $pdo->prepare('INSERT INTO firewall_package_updates (firewall_id, name, current_version, new_version, checked_at) VALUES (?, ?, ?, ?, ?)');
        foreach ($rows as $name => [$from, $to]) {
            $ins->execute([$firewallId, $name, $from, $to, $checked]);
        }
        $pdo->prepare('UPDATE firewalls SET packages_checked_at = ? WHERE id = ?')->execute([$checked, $firewallId]);
        return count($rows);
    }
}

if (!function_exists('health_ingest_gateways')) {
    /**
     * Replace a firewall's gateway state, recording transitions.
     */
    function health_ingest_gateways(int $firewallId, array $gateways): int {
        $existing = [];
        $stmt = db()->prepare('SELECT name, status FROM firewall_gateways WHERE firewall_id = ?');
        $stmt->execute([$firewallId]);
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $existing[$row['name']] = $row['status'];
        }

        $seen  = [];
        $count = 0;
        $rows  = [];

        foreach ($gateways as $gw) {
            if (!is_array($gw)) {
                continue;
            }
            $name = health_clean_string($gw['name'] ?? null, 64);
            if ($name === null) {
                continue;
            }

            $status  = strtolower((string)(health_clean_string($gw['status'] ?? null, 32) ?? 'unknown'));
            $latency = health_clamp_float($gw['latency_ms'] ?? $gw['delay'] ?? null, 0, 100000);
            $loss    = health_clamp_float($gw['loss_percent'] ?? $gw['loss'] ?? null, 0, 100);
            $stddev  = health_clamp_float($gw['stddev_ms'] ?? $gw['stddev'] ?? null, 0, 100000);

            // Record the transition before overwriting the current row.
            if (array_key_exists($name, $existing) && $existing[$name] !== $status) {
                db()->prepare(
                    'INSERT INTO firewall_gateway_events
                        (firewall_id, gateway_name, from_status, to_status, latency_ms, loss_percent)
                     VALUES (?,?,?,?,?,?)'
                )->execute([$firewallId, $name, $existing[$name], $status, $latency, $loss]);
            }

            $rows[] = [
                $firewallId, $name,
                health_clean_string($gw['interface'] ?? null, 64),
                health_clean_string($gw['address'] ?? null, 45),
                health_clean_string($gw['monitor'] ?? null, 45),
                $status, $latency, $stddev, $loss,
                !empty($gw['is_default']) ? 1 : 0,
                health_clean_string($gw['gateway_group'] ?? null, 64),
                isset($gw['priority']) && is_numeric($gw['priority']) ? (int)$gw['priority'] : null,
            ];

            $seen[] = $name;
            $count++;
        }

        health_upsert_rows('firewall_gateways',
            ['firewall_id', 'name', 'interface', 'address', 'monitor', 'status', 'latency_ms', 'stddev_ms', 'loss_percent', 'is_default', 'gateway_group', 'priority'],
            ['interface', 'address', 'monitor', 'status', 'latency_ms', 'stddev_ms', 'loss_percent', 'is_default', 'gateway_group', 'priority'], $rows);
        health_prune($firewallId, 'firewall_gateways', 'name', $seen);
        return $count;
    }
}

if (!function_exists('health_wireguard_status')) {
    /**
     * What a WireGuard peer's last handshake actually says about it.
     *
     * WireGuard is connectionless. A peer handshakes when it has traffic to
     * send and rekeys about every two minutes while it does; an idle laptop or
     * a phone with its screen off sends nothing and handshakes not at all. The
     * agent calls anything past 180 seconds "down", so every idle peer raised a
     * vpn.down incident that the next packet resolved minutes later - noise
     * that looked exactly like a tunnel that had genuinely failed.
     *
     * Three states instead of two: up (handshaking now), idle (quiet, but
     * within the window a working peer can be quiet for) and down (past it, or
     * never connected at all). Only the last is a fault.
     *
     * @param string|null $handshake Last handshake as stored ('Y-m-d H:i:s'), or null.
     */
    function health_wireguard_status(?string $handshake): string {
        if ($handshake === null || $handshake === '' || str_starts_with($handshake, '0000')) {
            return 'down';
        }

        $ts = strtotime($handshake);
        if ($ts === false) {
            return 'down';
        }

        // A handshake in the future is a clock difference, not a fault.
        $age = max(0, time() - $ts);
        if ($age <= 180) {
            return 'up';
        }

        return $age <= health_thresholds()['wg_idle'] ? 'idle' : 'down';
    }
}

if (!function_exists('health_ingest_vpn')) {
    /**
     * Replace a firewall's VPN tunnel state, recording transitions.
     */
    function health_ingest_vpn(int $firewallId, array $tunnels): int {
        $existing = [];
        $stmt = db()->prepare('SELECT vpn_type, name, status FROM firewall_vpn_tunnels WHERE firewall_id = ?');
        $stmt->execute([$firewallId]);
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $existing[$row['vpn_type'] . '|' . $row['name']] = $row['status'];
        }

        $seen  = [];
        $count = 0;
        $rows  = [];

        foreach ($tunnels as $t) {
            if (!is_array($t)) {
                continue;
            }
            $type = strtolower((string)($t['type'] ?? $t['vpn_type'] ?? ''));
            if (!in_array($type, ['wireguard', 'openvpn', 'ipsec'], true)) {
                continue;
            }
            $name = health_clean_string($t['name'] ?? null, 128);
            if ($name === null) {
                continue;
            }

            $status = strtolower((string)(health_clean_string($t['status'] ?? null, 32) ?? 'unknown'));
            $handshake = health_parse_timestamp($t['latest_handshake'] ?? null);

            // Decided here rather than on the firewall, so every agent already
            // in the field - all of which send the 180-second verdict - gets
            // the same answer, and the alert evaluator and the health page read
            // one definition instead of each carrying their own.
            if ($type === 'wireguard') {
                $status = health_wireguard_status($handshake);
            }
            $key    = $type . '|' . $name;

            if (array_key_exists($key, $existing) && $existing[$key] !== $status) {
                db()->prepare(
                    'INSERT INTO firewall_vpn_events (firewall_id, vpn_type, name, from_status, to_status)
                     VALUES (?,?,?,?,?)'
                )->execute([$firewallId, $type, $name, $existing[$key], $status]);
            }

            $rows[] = [
                $firewallId, $type, $name,
                health_clean_string($t['peer'] ?? null, 255),
                health_clean_string($t['endpoint'] ?? null, 255),
                $status,
                array_key_exists('enabled', $t) ? (!empty($t['enabled']) ? 1 : 0) : 1,
                $handshake,
                health_parse_timestamp($t['connected_since'] ?? null),
                isset($t['rx_bytes']) && is_numeric($t['rx_bytes']) ? max(0, (int)$t['rx_bytes']) : null,
                isset($t['tx_bytes']) && is_numeric($t['tx_bytes']) ? max(0, (int)$t['tx_bytes']) : null,
            ];

            $seen[] = $key;
            $count++;
        }
        health_upsert_rows('firewall_vpn_tunnels',
            ['firewall_id', 'vpn_type', 'name', 'peer', 'endpoint', 'status', 'enabled', 'latest_handshake', 'connected_since', 'rx_bytes', 'tx_bytes'],
            ['peer', 'endpoint', 'status', 'enabled', 'latest_handshake', 'connected_since', 'rx_bytes', 'tx_bytes'], $rows);

        // Prune on the composite key.
        try {
            $rows = db()->prepare('SELECT id, vpn_type, name FROM firewall_vpn_tunnels WHERE firewall_id = ?');
            $rows->execute([$firewallId]);
            foreach ($rows->fetchAll(PDO::FETCH_ASSOC) as $row) {
                if (!in_array($row['vpn_type'] . '|' . $row['name'], $seen, true)) {
                    db()->prepare('DELETE FROM firewall_vpn_tunnels WHERE id = ?')->execute([$row['id']]);
                }
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: VPN prune failed: ' . $e->getMessage());
        }

        return $count;
    }
}

if (!function_exists('health_ingest_carp')) {
    /**
     * Store CARP virtual-IP state and roll it up to a node-level state.
     */
    function health_ingest_carp(int $firewallId, array $carp): int {
        // Allow either a list of VHIDs or {enabled, vhids:[...]}
        $vhids  = $carp['vhids'] ?? $carp;
        $seen   = [];
        $count  = 0;
        $states = [];

        if (is_array($vhids)) {
            foreach ($vhids as $v) {
                if (!is_array($v)) {
                    continue;
                }
                $vhid = health_clean_string($v['vhid'] ?? null, 16);
                if ($vhid === null) {
                    continue;
                }
                $state = strtoupper((string)(health_clean_string($v['state'] ?? null, 16) ?? 'INIT'));
                if (!in_array($state, ['MASTER', 'BACKUP', 'INIT'], true)) {
                    $state = 'INIT';
                }

                db()->prepare(
                    'INSERT INTO firewall_carp (firewall_id, vhid, interface, address, state, advskew, advbase)
                     VALUES (?,?,?,?,?,?,?)
                     ON DUPLICATE KEY UPDATE
                        interface = VALUES(interface), address = VALUES(address), state = VALUES(state),
                        advskew = VALUES(advskew), advbase = VALUES(advbase)'
                )->execute([
                    $firewallId, $vhid,
                    health_clean_string($v['interface'] ?? null, 64),
                    health_clean_string($v['address'] ?? null, 45),
                    $state,
                    isset($v['advskew']) && is_numeric($v['advskew']) ? (int)$v['advskew'] : null,
                    isset($v['advbase']) && is_numeric($v['advbase']) ? (int)$v['advbase'] : null,
                ]);

                $seen[]   = $vhid;
                $states[] = $state;
                $count++;
            }
        }

        health_prune($firewallId, 'firewall_carp', 'vhid', $seen);

        // A node is MASTER if it holds any MASTER VHID.
        $nodeState = null;
        if ($states) {
            $nodeState = in_array('MASTER', $states, true) ? 'MASTER'
                       : (in_array('BACKUP', $states, true) ? 'BACKUP' : 'INIT');
        }

        db()->prepare(
            'UPDATE firewalls
                SET carp_enabled = ?, carp_state = ?, carp_peer_host = ?, carp_sync_status = ?
              WHERE id = ?'
        )->execute([
            $count > 0 ? 1 : 0,
            $nodeState,
            health_clean_string($carp['peer_host'] ?? null, 255),
            health_clean_string($carp['sync_status'] ?? null, 32),
            $firewallId,
        ]);

        return $count;
    }
}

if (!function_exists('health_ingest_services')) {
    /**
     * Replace the service list for a firewall.
     *
     * Only services the agent reported are kept, so a firewall that does not
     * run OpenVPN simply has no OpenVPN row rather than a permanently "stopped"
     * one.
     */
    function health_ingest_services(int $firewallId, array $services): int {
        $seen  = [];
        $count = 0;
        $rows  = [];

        foreach ($services as $svc) {
            if (!is_array($svc)) {
                continue;
            }
            $name = health_clean_string($svc['name'] ?? null, 64);
            if ($name === null) {
                continue;
            }

            $rows[] = [
                $firewallId, $name,
                health_clean_string($svc['description'] ?? null, 128),
                !empty($svc['running']) ? 1 : 0,
                array_key_exists('enabled', $svc) ? (!empty($svc['enabled']) ? 1 : 0) : 1,
            ];

            $seen[] = $name;
            $count++;
        }

        health_upsert_rows('firewall_services', ['firewall_id', 'name', 'description', 'running', 'enabled'], ['description', 'running', 'enabled'], $rows);
        health_prune($firewallId, 'firewall_services', 'name', $seen);
        return $count;
    }
}

if (!function_exists('health_ingest_certificates')) {
    /**
     * Store certificate metadata.
     *
     * days_remaining is computed here from not_after rather than trusted from
     * the agent, so a firewall with a skewed clock cannot hide an expiry.
     */
    function health_ingest_certificates(int $firewallId, array $certs): int {
        $seen  = [];
        $count = 0;
        $rows  = [];

        foreach ($certs as $c) {
            if (!is_array($c)) {
                continue;
            }
            $refid = health_clean_string($c['refid'] ?? $c['id'] ?? null, 64);
            if ($refid === null) {
                continue;
            }

            $notAfter  = health_parse_timestamp($c['not_after'] ?? $c['valid_to'] ?? null);
            $notBefore = health_parse_timestamp($c['not_before'] ?? $c['valid_from'] ?? null);

            $daysRemaining = null;
            if ($notAfter !== null) {
                $daysRemaining = (int)floor((strtotime($notAfter) - time()) / 86400);
            }

            $rows[] = [
                $firewallId, $refid,
                health_clean_string($c['name'] ?? $c['descr'] ?? null, 255),
                health_clean_string($c['issuer'] ?? null, 255),
                health_clean_string($c['subject'] ?? null, 255),
                health_clean_string($c['type'] ?? null, 32),
                $notBefore, $notAfter, $daysRemaining,
                health_clean_string($c['in_use'] ?? null, 255),
            ];

            $seen[] = $refid;
            $count++;
        }

        health_upsert_rows('firewall_certificates',
            ['firewall_id', 'refid', 'name', 'issuer', 'subject', 'cert_type', 'not_before', 'not_after', 'days_remaining', 'in_use'],
            ['name', 'issuer', 'subject', 'cert_type', 'not_before', 'not_after', 'days_remaining', 'in_use'], $rows);
        health_prune($firewallId, 'firewall_certificates', 'refid', $seen);
        return $count;
    }
}

if (!function_exists('health_upsert_rows')) {
    /**
     * One INSERT ... ON DUPLICATE KEY UPDATE for many rows (performance review 2026-12-15): a check-in stored each
     * service, certificate, gateway and tunnel with its own statement, 30 of the 82 a full check-in sent. Rows are
     * applied in order, so an object reported twice ends with its last values, as before.
     *
     * @param string[] $columns insert columns, in the order of each row's values
     * @param string[] $update  columns updated on a duplicate key (to VALUES(column))
     * @param array[]  $rows    value lists
     */
    function health_upsert_rows(string $table, array $columns, array $update, array $rows): void {
        $tuple = '(' . implode(',', array_fill(0, count($columns), '?')) . ')';
        $set = implode(', ', array_map(fn($c) => "{$c} = VALUES({$c})", $update));
        foreach (array_chunk($rows, 200) as $chunk) {
            db()->prepare("INSERT INTO `{$table}` (" . implode(', ', $columns) . ') VALUES ' . implode(',', array_fill(0, count($chunk), $tuple))
                          . " ON DUPLICATE KEY UPDATE {$set}")
                ->execute(array_merge(...$chunk));
        }
    }
}

if (!function_exists('health_prune')) {
    /**
     * Remove rows for objects the agent no longer reports.
     *
     * @param string[] $seen Keys present in this report
     */
    function health_prune(int $firewallId, string $table, string $keyColumn, array $seen): void {
        try {
            if (!$seen) {
                db()->prepare("DELETE FROM `{$table}` WHERE firewall_id = ?")->execute([$firewallId]);
                return;
            }
            $ph = implode(',', array_fill(0, count($seen), '?'));
            $sql = "DELETE FROM `{$table}` WHERE firewall_id = ? AND `{$keyColumn}` NOT IN ({$ph})";
            db()->prepare($sql)->execute(array_merge([$firewallId], $seen));
        } catch (Throwable $e) {
            error_log("OPNMGR: health_prune({$table}) failed: " . $e->getMessage());
        }
    }
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

if (!function_exists('health_thresholds')) {
    /**
     * Configurable warning thresholds.
     *
     * @return array{cert_critical:int, cert_high:int, cert_medium:int,
     *               gw_loss:float, gw_latency:float, wg_idle:int}
     */
    function health_thresholds(): array {
        static $cache = null;
        if ($cache !== null) {
            return $cache;
        }

        $defaults = [
            'cert_warn_days_critical'     => 7,
            'cert_warn_days_high'         => 14,
            'cert_warn_days_medium'       => 30,
            'health_gateway_loss_warn'    => 5,
            'health_gateway_latency_warn' => 150,
            // How long a WireGuard peer may go without a handshake before it
            // counts as down rather than idle. See health_wireguard_status().
            'health_wireguard_idle_minutes' => 15,
        ];

        try {
            $rows = db()->query('SELECT `name`,`value` FROM settings')->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
        } catch (Throwable $e) {
            $rows = [];
        }

        foreach ($defaults as $k => $v) {
            if (isset($rows[$k]) && is_numeric($rows[$k])) {
                $defaults[$k] = $rows[$k] + 0;
            }
        }

        $cache = [
            'cert_critical' => (int)$defaults['cert_warn_days_critical'],
            'cert_high'     => (int)$defaults['cert_warn_days_high'],
            'cert_medium'   => (int)$defaults['cert_warn_days_medium'],
            'gw_loss'       => (float)$defaults['health_gateway_loss_warn'],
            'gw_latency'    => (float)$defaults['health_gateway_latency_warn'],
            'wg_idle'       => max(180, (int)$defaults['health_wireguard_idle_minutes'] * 60),
        ];
        return $cache;
    }
}

if (!function_exists('health_for_firewall')) {
    /**
     * Everything known about one firewall's health.
     */
    function health_for_firewall(int $firewallId): array {
        $out = ['gateways' => [], 'vpn' => [], 'carp' => [], 'services' => [], 'certificates' => []];

        try {
            $q = function (string $sql) use ($firewallId) {
                $stmt = db()->prepare($sql);
                $stmt->execute([$firewallId]);
                return $stmt->fetchAll(PDO::FETCH_ASSOC);
            };

            $out['gateways']     = $q('SELECT * FROM firewall_gateways WHERE firewall_id = ? ORDER BY is_default DESC, name');
            $out['vpn']          = $q('SELECT * FROM firewall_vpn_tunnels WHERE firewall_id = ? ORDER BY vpn_type, name');
            $out['carp']         = $q('SELECT * FROM firewall_carp WHERE firewall_id = ? ORDER BY vhid');
            $out['services']     = $q('SELECT * FROM firewall_services WHERE firewall_id = ? ORDER BY name');
            $out['certificates'] = $q('SELECT * FROM firewall_certificates WHERE firewall_id = ? ORDER BY ' . health_cert_in_use_sql() . ' DESC, days_remaining IS NULL, days_remaining');
        } catch (Throwable $e) {
            error_log('OPNMGR: health_for_firewall failed: ' . $e->getMessage());
        }

        return $out;
    }
}

if (!function_exists('health_gateway_severity')) {
    /**
     * Severity for a gateway row: ok, warning or critical.
     */
    function health_gateway_severity(array $gw): string {
        $t = health_thresholds();
        $status = strtolower((string)($gw['status'] ?? ''));

        if (in_array($status, ['down', 'force_down'], true)) {
            return 'critical';
        }
        if ($gw['loss_percent'] !== null && (float)$gw['loss_percent'] >= $t['gw_loss']) {
            return 'warning';
        }
        if ($gw['latency_ms'] !== null && (float)$gw['latency_ms'] >= $t['gw_latency']) {
            return 'warning';
        }
        if (in_array($status, ['loss', 'delay', 'degraded'], true)) {
            return 'warning';
        }
        return 'ok';
    }
}

if (!function_exists('health_cert_in_use')) {
    /**
     * Certificate expiry only matters for certificates in use (3.102.1). OPNsense keeps every certificate ever created
     * (the install's self-signed one, everything ACME superseded), so counting them all warned about leftovers.
     * A certificate counts unless the agent positively reports it unused; NULL (an agent too old to say) still counts,
     * so those firewalls keep their warnings. The same rule as cron/evaluate_alerts.php.
     */
    if (!defined('HEALTH_CERT_UNUSED')) { define('HEALTH_CERT_UNUSED', ['no', '0', 'false', 'unused']); }

    function health_cert_in_use(array $cert): bool {
        return !in_array(strtolower(trim((string)($cert['in_use'] ?? ''))), HEALTH_CERT_UNUSED, true);
    }

    /** The same rule as a SQL condition; $alias is a table alias such as 'c' (or '' for none). */
    function health_cert_in_use_sql(string $alias = ''): string {
        $col = ($alias !== '' ? preg_replace('/[^a-z_]/i', '', $alias) . '.' : '') . 'in_use';
        return "LOWER(TRIM(COALESCE({$col}, ''))) NOT IN ('" . implode("','", HEALTH_CERT_UNUSED) . "')";
    }
}

if (!function_exists('health_cert_severity')) {
    /**
     * Severity for a certificate based on days remaining.
     */
    function health_cert_severity(?int $daysRemaining): string {
        if ($daysRemaining === null) {
            return 'unknown';
        }
        $t = health_thresholds();
        if ($daysRemaining < 0)                  return 'expired';
        if ($daysRemaining <= $t['cert_critical']) return 'critical';
        if ($daysRemaining <= $t['cert_high'])     return 'high';
        if ($daysRemaining <= $t['cert_medium'])   return 'medium';
        return 'ok';
    }
}

if (!function_exists('health_fleet_summary')) {
    /**
     * Fleet-wide health roll-up for the dashboard and health page.
     */
    function health_fleet_summary(): array {
        $t = health_thresholds();
        // Restricted to the signed-in user's customer scope; unrestricted
        // users and system contexts count the whole fleet as before.
        $scoped = scope_customer_ids() !== null;
        [$sw, $sp] = scope_sql('f.customer_id');
        $inScope = $scoped ? " AND firewall_id IN (SELECT f.id FROM firewalls f WHERE {$sw})" : '';
        $sp = $scoped ? $sp : [];
        $count = function (string $sql, array $params = []) use ($inScope, $sp): int {
            $stmt = db()->prepare($sql . $inScope);
            $stmt->execute(array_merge($params, $sp));
            return (int)$stmt->fetchColumn();
        };
        $summary = [
            'gateways_down'   => 0,
            'gateways_warn'   => 0,
            'vpn_down'        => 0,
            'services_stopped'=> 0,
            'certs_expired'   => 0,
            'certs_expiring'  => 0,
            'carp_init'       => 0,
        ];

        try {
            $summary['gateways_down'] = $count(
                "SELECT COUNT(*) FROM firewall_gateways WHERE LOWER(status) IN ('down','force_down')"
            );

            $summary['gateways_warn'] = $count(
                "SELECT COUNT(*) FROM firewall_gateways
                  WHERE (LOWER(status) IN ('loss','delay','degraded')
                     OR loss_percent >= ? OR latency_ms >= ?)",
                [$t['gw_loss'], $t['gw_latency']]
            );

            // Monitored tunnels only (3.101.4): clients going down is normal unless someone switched them on.
            require_once __DIR__ . '/vpn/alerts.php';
            $ids = null;
            if ($scoped) {
                $q = db()->prepare("SELECT f.id FROM firewalls f WHERE {$sw}");
                $q->execute($sp);
                $ids = array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
            }
            $summary['vpn_down'] = array_sum(vpn_monitored_down($ids));

            $summary['services_stopped'] = $count(
                'SELECT COUNT(*) FROM firewall_services WHERE enabled = 1 AND running = 0'
            );

            $summary['certs_expired'] = $count(
                'SELECT COUNT(*) FROM firewall_certificates WHERE days_remaining IS NOT NULL AND days_remaining < 0 AND ' . health_cert_in_use_sql()
            );

            $summary['certs_expiring'] = $count(
                'SELECT COUNT(*) FROM firewall_certificates
                  WHERE days_remaining IS NOT NULL AND days_remaining >= 0 AND days_remaining <= ? AND ' . health_cert_in_use_sql(),
                [$t['cert_medium']]
            );

            $summary['carp_init'] = $count(
                "SELECT COUNT(*) FROM firewall_carp WHERE state = 'INIT'"
            );
        } catch (Throwable $e) {
            error_log('OPNMGR: health_fleet_summary failed: ' . $e->getMessage());
        }

        return $summary;
    }
}

if (!function_exists('health_gateway_flapping')) {
    /**
     * Gateways that changed state repeatedly in a recent window.
     *
     * A gateway that is cleanly down is one problem; one that is oscillating is
     * a different and often more urgent one, and a point-in-time status cannot
     * show it.
     */
    function health_gateway_flapping(int $hours = 24, int $minTransitions = 4): array {
        [$sw, $sp] = scope_sql('f.customer_id');
        try {
            $stmt = db()->prepare(
                'SELECT e.firewall_id, f.hostname, e.gateway_name, COUNT(*) AS transitions,
                        MAX(e.occurred_at) AS last_change
                   FROM firewall_gateway_events e
                   JOIN firewalls f ON f.id = e.firewall_id
                  WHERE e.occurred_at >= (NOW() - INTERVAL ? HOUR) AND ' . $sw . '
                  GROUP BY e.firewall_id, f.hostname, e.gateway_name
                 HAVING transitions >= ?
                  ORDER BY transitions DESC'
            );
            $stmt->execute(array_merge([$hours], $sp, [$minTransitions]));
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            error_log('OPNMGR: health_gateway_flapping failed: ' . $e->getMessage());
            return [];
        }
    }
}

if (!function_exists('health_expiring_certificates')) {
    /**
     * Certificates at or past a warning threshold, fleet-wide.
     */
    function health_expiring_certificates(?int $withinDays = null): array {
        $t = health_thresholds();
        $within = $withinDays ?? $t['cert_medium'];
        [$sw, $sp] = scope_sql('f.customer_id');

        try {
            $stmt = db()->prepare(
                'SELECT c.*, f.hostname, cu.name AS customer_name
                   FROM firewall_certificates c
                   JOIN firewalls f ON f.id = c.firewall_id
                   LEFT JOIN customers cu ON cu.id = f.customer_id
                  WHERE c.days_remaining IS NOT NULL AND c.days_remaining <= ? AND ' . health_cert_in_use_sql('c') . ' AND ' . $sw . '
                  ORDER BY c.days_remaining'
            );
            $stmt->execute(array_merge([$within], $sp));
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            error_log('OPNMGR: health_expiring_certificates failed: ' . $e->getMessage());
            return [];
        }
    }
}

if (!function_exists('health_resolve_ha_pairs')) {
    /**
     * Link CARP peers to each other where both are managed here.
     *
     * Used later to avoid updating or rebooting both members of an HA pair at
     * the same time. Matches on the reported peer host against hostname, WAN or
     * LAN address.
     *
     * @return int Number of links made
     */
    function health_resolve_ha_pairs(): int {
        $linked = 0;
        try {
            $rows = db()->query(
                "SELECT id, hostname, carp_peer_host FROM firewalls
                  WHERE carp_enabled = 1 AND carp_peer_host IS NOT NULL AND carp_peer_host <> ''"
            )->fetchAll(PDO::FETCH_ASSOC);

            foreach ($rows as $row) {
                $peer = db()->prepare(
                    'SELECT id FROM firewalls
                      WHERE id <> ? AND (hostname = ? OR wan_ip = ? OR lan_ip = ? OR ip_address = ?)
                      LIMIT 1'
                );
                $peer->execute([
                    $row['id'], $row['carp_peer_host'], $row['carp_peer_host'],
                    $row['carp_peer_host'], $row['carp_peer_host'],
                ]);
                $peerId = $peer->fetchColumn();

                if ($peerId) {
                    db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')
                        ->execute([(int)$peerId, (int)$row['id']]);
                    $linked++;
                }
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: health_resolve_ha_pairs failed: ' . $e->getMessage());
        }
        return $linked;
    }
}

if (!function_exists('health_gateway_label')) {
    /**
     * Human label for an OPNsense gateway status.
     *
     * OPNsense reports "none" to mean "no problems detected", which reads as
     * missing rather than healthy. The raw value is kept in the database; this
     * is presentation only.
     */
    function health_gateway_label(?string $status): string {
        return match (strtolower((string)$status)) {
            'none', 'online', 'ok' => 'online',
            'down'                 => 'down',
            'force_down'           => 'forced down',
            'loss'                 => 'packet loss',
            'delay'                => 'high latency',
            'loss,delay', 'delay,loss' => 'loss + latency',
            'degraded'             => 'degraded',
            ''                     => 'unknown',
            default                => strtolower((string)$status),
        };
    }
}

if (!function_exists('agent_health_fleet')) {
    /**
     * Agent-side health across the fleet (P2 #22).
     *
     * Everything here is already recorded by the check-in path; this assembles
     * it into the questions an operator actually asks: is the agent current, is
     * it talking, is its clock sane, is it authenticating, and can it sign.
     */
    function agent_health_fleet(): array {
        try {
            $latest = '';
            $manifest = dirname(__DIR__) . '/downloads/manifest.json';
            if (is_file($manifest)) {
                require_once __DIR__ . '/agent_update.php';
                $target = latest_agent_artifact();
                $latest = $target['ok'] ? $target['version'] : '';
            }

            [$sw, $sp] = scope_sql('f.customer_id');
            $stmt = db()->prepare("
                SELECT f.id, f.hostname, f.status, f.agent_version, f.last_checkin,
                       f.checkin_interval, f.agent_auth_failures, f.agent_last_auth_failure_at,
                       f.agent_signing_supported, f.agent_clock_skew_seconds,
                       f.api_key_confirmed, f.last_update_result, f.last_update_error,
                       c.name AS customer_name,
                       TIMESTAMPDIFF(SECOND, f.last_checkin, NOW()) AS seconds_since_checkin
                  FROM firewalls f
                  LEFT JOIN customers c ON c.id = f.customer_id
                 WHERE {$sw}
                 ORDER BY f.hostname
            ");
            $stmt->execute($sp);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

            foreach ($rows as &$r) {
                $r['latest_agent_version'] = $latest;
                $r['outdated'] = $latest !== '' && !empty($r['agent_version'])
                    && version_compare($r['agent_version'], $latest, '<');

                // A check-in more than three intervals late is overdue, not just
                // slightly behind.
                $interval = max(60, (int)($r['checkin_interval'] ?: 180));
                $silent   = $r['seconds_since_checkin'];
                $r['overdue'] = $silent !== null && (int)$silent > ($interval * 3);

                // Anything beyond a minute of skew will break signed requests
                // long before it breaks anything else.
                $skew = $r['agent_clock_skew_seconds'];
                $r['clock_skewed'] = $skew !== null && abs((int)$skew) > 60;
            }
            unset($r);

            return $rows;
        } catch (Throwable $e) {
            error_log('OPNMGR: agent_health_fleet failed: ' . $e->getMessage());
            return [];
        }
    }
}

if (!function_exists('carp_split_brain')) {
    /**
     * VHIDs that BOTH members of a linked HA pair report as MASTER.
     *
     * Two MASTERs for one virtual IP means both firewalls answer for it, which
     * breaks traffic in ways that look like intermittent loss. Before 3.82.0
     * only the INIT state raised an incident, so this went unnoticed.
     *
     * Only rows updated within $freshMinutes count on both sides: a member that
     * stopped reporting is an offline problem, not a split brain.
     *
     * @return array<int,array{vhid:string,interface:?string,address:?string,peer_id:int}>
     */
    function carp_split_brain(int $firewallId, int $freshMinutes = 15): array {
        $peer = db()->prepare('SELECT ha_peer_firewall_id FROM firewalls WHERE id = ? AND carp_enabled = 1');
        $peer->execute([$firewallId]);
        $peerId = (int)$peer->fetchColumn();
        if ($peerId <= 0 || $peerId === $firewallId) {
            return [];
        }
        $stmt = db()->prepare(
            'SELECT a.vhid, a.interface, a.address
               FROM firewall_carp a
               JOIN firewall_carp b ON b.firewall_id = ? AND b.vhid = a.vhid
              WHERE a.firewall_id = ?
                AND a.state = "MASTER" AND b.state = "MASTER"
                AND a.updated_at >= NOW() - INTERVAL ? MINUTE
                AND b.updated_at >= NOW() - INTERVAL ? MINUTE
              ORDER BY a.vhid'
        );
        $stmt->execute([$peerId, $firewallId, $freshMinutes, $freshMinutes]);
        return array_map(fn($r) => $r + ['peer_id' => $peerId], $stmt->fetchAll(PDO::FETCH_ASSOC));
    }
}
