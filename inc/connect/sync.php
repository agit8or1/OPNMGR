<?php
/**
 * State synchronisation to a connected application (opnmgr-clientst0r/1): firewall inventory, health, VPN status,
 * security posture and configuration drift (§4 optional event types).
 *
 * Sent only when ALL hold: the connection is active; the profile was negotiated; the peer accepts the event type
 * (its discovery `events`); the kind is enabled on the connection (all off by default); the firewall's customer
 * is granted by the peer; the firewall is not excluded. A state is sent when it changed (hash of the data without
 * volatile members), plus a daily reconciliation snapshot; health at most every 5 minutes unless connectivity
 * changed. A failed send leaves the state pending and the newest state is retried next run (a newer state
 * supersedes an older one; revisions are monotonic per firewall and kind).
 *
 * Data minimisation: no configuration contents, credentials, keys or log lines; model and serial only with the
 * connection's share_hardware opt-in; unknown values are null (never "fine").
 *
 * @since 3.87.0
 */

require_once __DIR__ . '/core.php';
require_once __DIR__ . '/outbound.php';
require_once __DIR__ . '/inbound.php';
require_once __DIR__ . '/../firewall_health.php';   // health_cert_in_use_sql()

use Agit8or\Connect\Json;

const CONNECT_SYNC_KINDS = [
    'inventory' => 'opnmgr.firewall.inventory',
    'health' => 'opnmgr.firewall.health',
    'vpn' => 'opnmgr.vpn.status',
    'posture' => 'opnmgr.security.posture',
    'drift' => 'opnmgr.config.drift',
];
const CONNECT_SYNC_RECONCILE_SECONDS = 86400;
const CONNECT_SYNC_HEALTH_MIN_SECONDS = 300;
const CONNECT_STALE_SECONDS = 900;

if (!function_exists('connect_sync_run')) {
    /** One pass over every eligible connection. @return array{sent:int, unchanged:int, failed:int, skipped:int} */
    function connect_sync_run(?int $onlyConnection = null): array
    {
        $tot = ['sent' => 0, 'unchanged' => 0, 'failed' => 0, 'skipped' => 0];
        if (!connect_enabled() || connect_kill_switch()) {
            return $tot;
        }
        foreach (connect_connections() as $c) {
            if ($c['state'] !== 'active' || ($onlyConnection !== null && (int)$c['id'] !== $onlyConnection)) {
                continue;
            }
            foreach (connect_sync_connection($c) as $k => $v) {
                $tot[$k] += $v;
            }
            connect_update((int)$c['id'], ['last_sync_at' => date('Y-m-d H:i:s')]);
        }
        return $tot;
    }

    /** Which kinds this connection may send now. @return array<string,string> kind => event type */
    function connect_sync_kinds(array $c): array
    {
        $neg = Json::members(Json::decode($c['negotiated_extensions'] ?: '{}')) ?? [];
        if (($neg[CONNECT_PROFILE_EXTENSION] ?? null) !== 1) {
            return [];
        }
        $accepts = json_decode((string)($c['peer_events'] ?? ''), true) ?: [];
        $out = [];
        foreach (CONNECT_SYNC_KINDS as $kind => $type) {
            if (!empty($c["sync_{$kind}"]) && in_array($type, $accepts, true)) {
                $out[$kind] = $type;
            }
        }
        return $out;
    }

    function connect_sync_connection(array $c): array
    {
        $tot = ['sent' => 0, 'unchanged' => 0, 'failed' => 0, 'skipped' => 0];
        $kinds = connect_sync_kinds($c);
        if (!$kinds) {
            return $tot;
        }
        $connId = (int)$c['id'];
        // Firewalls of customers the peer granted, minus exclusions.
        $s = db()->prepare("SELECT f.id, g.customer_id FROM firewalls f
                              JOIN connect_tenant_grants g ON g.connection_id = ? AND g.direction = 'peer' AND g.active = 1 AND g.customer_id = f.customer_id
                         LEFT JOIN connect_sync_exclusions x ON x.connection_id = ? AND x.firewall_id = f.id
                             WHERE x.firewall_id IS NULL");
        $s->execute([$connId, $connId]);
        $eligible = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $eligible[(int)$r['id']] = (int)$r['customer_id'];
        }
        // Firewalls we told the peer about that left (no longer eligible, or moved to another customer): one
        // removed=true inventory event under the customer the peer knew them by, BEFORE any new state is sent.
        if (isset($kinds['inventory'])) {
            $prev = db()->prepare("SELECT firewall_id, customer_id FROM connect_sync_state
                                    WHERE connection_id = ? AND kind = 'inventory' AND removed = 0 AND state_hash IS NOT NULL");
            $prev->execute([$connId]);
            foreach ($prev->fetchAll(PDO::FETCH_ASSOC) as $p) {
                $fw = (int)$p['firewall_id'];
                if (isset($eligible[$fw]) && (int)$p['customer_id'] === $eligible[$fw]) {
                    continue;
                }
                $r = connect_sync_removed($c, $fw);
                $tot[$r]++;
                if ($r !== 'failed') {
                    // Its next state (under a new customer, if any) is sent as new; revisions stay monotonic per
                    // firewall because the receiver orders by subject, not by tenant.
                    db()->prepare('UPDATE connect_sync_state SET state_hash = NULL, removed = 0 WHERE connection_id = ? AND firewall_id = ?')->execute([$connId, $fw]);
                } else {
                    unset($eligible[$fw]);   // never send new state before the removal went through
                }
            }
        }
        foreach ($eligible as $fwId => $customerId) {
            foreach ($kinds as $kind => $type) {
                $r = connect_sync_one($c, $fwId, $customerId, $kind, $type);
                $tot[$r]++;
            }
        }
        return $tot;
    }

    /** @return string sent|unchanged|failed|skipped */
    function connect_sync_one(array $c, int $fwId, int $customerId, string $kind, string $type): string
    {
        $data = match ($kind) {
            'inventory' => connect_sync_inventory($fwId, (bool)$c['share_hardware']),
            'health' => connect_sync_health($fwId),
            'vpn' => connect_sync_vpn($fwId),
            'posture' => connect_sync_posture($fwId),
            'drift' => connect_sync_drift($fwId),
        };
        if ($data === null) {
            return 'skipped';
        }
        $hash = hash('sha256', Json::canonical(connect_sync_stable($kind, $data)));
        $st = db()->prepare('SELECT * FROM connect_sync_state WHERE connection_id = ? AND firewall_id = ? AND kind = ?');
        $st->execute([(int)$c['id'], $fwId, $kind]);
        $state = $st->fetch(PDO::FETCH_ASSOC) ?: null;
        $age = $state && $state['sent_at'] ? time() - strtotime($state['sent_at']) : PHP_INT_MAX;
        $changed = !$state || $state['state_hash'] !== $hash || $state['removed'];
        // Per-connection timing (3.138.0), bounded: health at most every 1-60 minutes, reconciliation every 1-7 days.
        $healthEvery = max(60, min(3600, (int)($c['sync_health_seconds'] ?? CONNECT_SYNC_HEALTH_MIN_SECONDS)));
        $reconcileEvery = max(3600, min(604800, (int)($c['sync_reconcile_seconds'] ?? CONNECT_SYNC_RECONCILE_SECONDS)));
        if (!$changed && $age < $reconcileEvery) {
            return 'unchanged';
        }
        $marker = $kind === 'health' ? ($data['connectivity'] ?? 'null') . '|' . ($data['stale'] ? '1' : '0') : null;
        if ($kind === 'health' && $state && $age < $healthEvery && $state['marker'] === $marker) {
            // At most every 5 minutes unless connectivity (or staleness) changed.
            return 'unchanged';
        }
        $rev = (int)($state['revision'] ?? 0) + 1;
        $data['revision'] = $rev;
        $errs = connect_catalog()->validateEventData(CONNECT_PROFILE, $type, $data);
        if ($errs) {
            error_log("OPNMGR connect sync: not sending invalid {$type} for firewall {$fwId}: " . implode('; ', array_slice($errs, 0, 3)));
            connect_sync_save($c, $fwId, $kind, $state, $rev - 1, $state['state_hash'] ?? null, $hash, 'built data does not match the profile', $state['marker'] ?? null);
            return 'failed';
        }
        $r = connect_send_event($c, $type, connect_tenant_id($customerId), $data, "opnmgr:fw-{$fwId}");
        if ($r['outcome'] !== 'success') {
            connect_sync_save($c, $fwId, $kind, $state, $rev - 1, $state['state_hash'] ?? null, $hash, $r['error'], $state['marker'] ?? null);
            return 'failed';
        }
        connect_sync_save($c, $fwId, $kind, $state, $rev, $hash, null, null, $marker);
        return 'sent';
    }

    function connect_sync_save(array $c, int $fwId, string $kind, ?array $state, int $rev, ?string $hash, ?string $pending, ?string $error,
                               ?string $marker = null): void
    {
        $cust = db()->prepare('SELECT customer_id FROM firewalls WHERE id = ?');
        $cust->execute([$fwId]);
        $customerId = $cust->fetchColumn();
        db()->prepare('INSERT INTO connect_sync_state (connection_id, firewall_id, kind, revision, state_hash, sent_at, pending_hash, last_error, removed, marker, customer_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                       ON DUPLICATE KEY UPDATE revision = VALUES(revision), state_hash = VALUES(state_hash), sent_at = VALUES(sent_at),
                           pending_hash = VALUES(pending_hash), last_error = VALUES(last_error), removed = 0, marker = VALUES(marker),
                           customer_id = IF(VALUES(pending_hash) IS NULL, VALUES(customer_id), customer_id)')
            ->execute([(int)$c['id'], $fwId, $kind, $rev, $hash, $pending === null ? date('Y-m-d H:i:s') : ($state['sent_at'] ?? null),
                       $pending, $error !== null ? mb_substr($error, 0, 255) : null, $marker, $customerId === false ? null : $customerId]);
    }

    function connect_sync_removed(array $c, int $fwId): string
    {
        $st = db()->prepare('SELECT revision, customer_id FROM connect_sync_state WHERE connection_id = ? AND firewall_id = ? AND kind = "inventory"');
        $st->execute([(int)$c['id'], $fwId]);
        $row = $st->fetch(PDO::FETCH_ASSOC) ?: [];
        // The removal goes to the customer the peer knew the firewall under, while the peer still grants it.
        $cust = isset($row['customer_id']) ? (int)$row['customer_id'] : null;
        if ($cust === null || connect_peer_grant_for_customer((int)$c['id'], $cust) === null) {
            db()->prepare('UPDATE connect_sync_state SET removed = 1 WHERE connection_id = ? AND firewall_id = ?')->execute([(int)$c['id'], $fwId]);
            return 'skipped';
        }
        $rev = (int)($row['revision'] ?? 0) + 1;
        $data = ['schema' => 'opnmgr.firewall.inventory/1', 'firewall' => ['id' => "fw-{$fwId}"], 'revision' => $rev, 'removed' => true, 'observed_at' => time()];
        $r = connect_send_event($c, CONNECT_SYNC_KINDS['inventory'], connect_tenant_id($cust), $data, "opnmgr:fw-{$fwId}");
        if ($r['outcome'] !== 'success') {
            return 'failed';
        }
        db()->prepare('UPDATE connect_sync_state SET removed = 1, revision = ? WHERE connection_id = ? AND firewall_id = ? AND kind = "inventory"')
            ->execute([$rev, (int)$c['id'], $fwId]);
        db()->prepare('UPDATE connect_sync_state SET removed = 1 WHERE connection_id = ? AND firewall_id = ?')->execute([(int)$c['id'], $fwId]);
        return 'sent';
    }

    /** Data without volatile members, for change detection. */
    function connect_sync_stable(string $kind, array $data): array
    {
        if ($kind === 'health_connectivity') {
            return [$data['connectivity'] ?? null, $data['stale'] ?? null];
        }
        unset($data['revision'], $data['observed_at'], $data['assessed_at'], $data['detected_at']);
        if ($kind === 'health') {
            // Round so jitter does not count as a change.
            foreach (['cpu_pct', 'memory_pct', 'disk_pct'] as $k) {
                if (isset($data[$k])) {
                    $data[$k] = (int)(round($data[$k] / 5) * 5);
                }
            }
            foreach ($data['gateways'] ?? [] as $i => $g) {
                $data['gateways'][$i]['latency_ms'] = isset($g['latency_ms']) ? (int)(round($g['latency_ms'] / 20) * 20) : null;
                $data['gateways'][$i]['loss_pct'] = isset($g['loss_pct']) ? (int)(round($g['loss_pct'] / 5) * 5) : null;
            }
        }
        if ($kind === 'vpn') {
            foreach ($data['tunnels'] ?? [] as $i => $t) {
                unset($data['tunnels'][$i]['rx_bytes'], $data['tunnels'][$i]['tx_bytes'], $data['tunnels'][$i]['last_handshake_at']);
            }
        }
        return $data;
    }

    // --- builders (OPNManager data -> profile data) ----------------------------------------------

    function connect_sync_firewall(int $fwId): ?array
    {
        $s = db()->prepare('SELECT f.*, s.name AS site_name FROM firewalls f LEFT JOIN sites s ON s.id = f.site_id WHERE f.id = ?');
        $s->execute([$fwId]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /**
     * The latest exposure assessment if it is recent (48 h) and not low-confidence (3.138.0): its score is the posture
     * risk_score, and the mgmt_exposed check gives management_exposure. Anything older or weaker stays unknown.
     */
    function connect_sync_exposure(int $fwId): ?array
    {
        $s = db()->prepare('SELECT score, confidence, findings, computed_at FROM exposure_assessments WHERE firewall_id = ? ORDER BY id DESC LIMIT 1');
        $s->execute([$fwId]);
        $a = $s->fetch(PDO::FETCH_ASSOC);
        if (!$a || $a['confidence'] === 'low' || strtotime((string)$a['computed_at']) < time() - 2 * 86400) {
            return null;
        }
        $f = json_decode((string)$a['findings'], true) ?: [];
        $keys = fn(string $list) => array_column(is_array($f[$list] ?? null) ? $f[$list] : [], 'key');
        $mgmt = in_array('mgmt_exposed', [...$keys('findings'), ...$keys('accepted')], true) ? 'exposed'
              : (in_array('mgmt_exposed', $keys('unknown'), true) ? null : 'restricted');
        return ['risk_score' => max(0, min(100, (int)$a['score'])), 'management_exposure' => $mgmt];
    }

    /** The assigned security profile's name, or null (3.138.0). */
    function connect_sync_profile_name(array $fw): ?string
    {
        try {
            require_once __DIR__ . '/../security/profiles.php';
            $p = security_profile_for_firewall($fw);
        } catch (Throwable $e) {
            return null;
        }
        return $p && isset($p['name']) ? mb_substr((string)$p['name'], 0, 60) : null;
    }

    function connect_sync_ts(?string $v): ?int
    {
        if ($v === null || $v === '' || str_starts_with($v, '0000')) {
            return null;
        }
        $t = strtotime($v);
        return $t !== false && $t > 1000000000 ? $t : null;
    }

    function connect_sync_ref(array $fw): array
    {
        return ['id' => 'fw-' . (int)$fw['id'], 'name' => mb_substr((string)$fw['hostname'], 0, 120), 'path' => '/firewall_details.php?id=' . (int)$fw['id']];
    }

    /** online | offline | degraded | null, from the last check-in. */
    function connect_sync_connectivity(array $fw): ?string
    {
        $last = connect_sync_ts($fw['last_checkin'] ?? null);
        if ($last === null) {
            return null;
        }
        if (time() - $last > CONNECT_STALE_SECONDS) {
            return 'offline';
        }
        return ($fw['status'] ?? '') === 'online' || time() - $last <= CONNECT_STALE_SECONDS ? 'online' : null;
    }

    function connect_sync_inventory(int $fwId, bool $shareHardware): ?array
    {
        $fw = connect_sync_firewall($fwId);
        if (!$fw) {
            return null;
        }
        $family = in_array($fw['platform_family'] ?? '', ['opnsense', 'pfsense'], true) ? $fw['platform_family'] : null;
        $edition = match (strtolower((string)($fw['platform_edition'] ?? ''))) {
            'community', 'ce' => $family === 'pfsense' ? 'ce' : 'community',
            'business' => 'business', 'plus' => 'plus',
            default => null,
        };
        $version = $fw['platform_os_version'] ?: ($fw['opnsense_version'] ?: ($fw['current_version'] ?: null));
        $latest = $fw['available_version'] ?: null;
        $support = $version === null ? null : (((int)($fw['updates_available'] ?? 0) === 1 || ($latest && $latest !== $version)) ? 'update_available' : 'supported');
        $cert = db()->prepare('SELECT MIN(not_after) AS earliest, SUM(days_remaining BETWEEN 0 AND 30) AS soon FROM firewall_certificates WHERE firewall_id = ? AND ' . health_cert_in_use_sql());
        $cert->execute([$fwId]);
        $cr = $cert->fetch(PDO::FETCH_ASSOC) ?: [];
        $backupStatus = match ((string)($fw['last_backup_status'] ?? '')) {
            'ok', 'success', 'succeeded' => 'ok',
            'failed', 'error' => 'failed',
            '' => connect_sync_ts($fw['last_backup_at'] ?? null) ? 'ok' : 'never',
            default => null,
        };
        $data = [
            'schema' => 'opnmgr.firewall.inventory/1', 'firewall' => connect_sync_ref($fw), 'revision' => 1, 'removed' => false,
            'platform' => ['family' => $family, 'edition' => $edition, 'version' => $version !== null ? mb_substr((string)$version, 0, 40) : null,
                           'latest_version' => $latest !== null ? mb_substr((string)$latest, 0, 40) : null, 'support_status' => $support],
            'connectivity' => connect_sync_connectivity($fw),
            'last_checkin_at' => connect_sync_ts($fw['last_checkin'] ?? null),
            'agent_version' => $fw['agent_version'] ? mb_substr((string)$fw['agent_version'], 0, 20) : null,
            'backup' => ['status' => $backupStatus, 'last_success_at' => $backupStatus === 'ok' ? connect_sync_ts($fw['last_backup_at'] ?? null) : null],
            'certificates' => ['earliest_expiry_at' => connect_sync_ts($cr['earliest'] ?? null), 'expiring_within_30_days' => isset($cr['soon']) ? (int)$cr['soon'] : null],
            'security_profile' => connect_sync_profile_name($fw),
            'observed_at' => time(),
        ];
        if (!empty($fw['site_id'])) {
            $data['site'] = array_filter(['id' => 'site-' . (int)$fw['site_id'], 'name' => $fw['site_name'] !== null ? mb_substr((string)$fw['site_name'], 0, 120) : null]);
        }
        if ($shareHardware) {
            // OPNManager does not collect model or serial number today: they are sent as unknown.
            $data['hardware'] = ['model' => null, 'serial' => null];
        }
        return $data;
    }

    function connect_sync_health(int $fwId): ?array
    {
        $fw = connect_sync_firewall($fwId);
        if (!$fw) {
            return null;
        }
        $last = connect_sync_ts($fw['last_checkin'] ?? null);
        $stale = $last === null || time() - $last > CONNECT_STALE_SECONDS;
        $gws = db()->prepare('SELECT name, status, latency_ms, loss_percent FROM firewall_gateways WHERE firewall_id = ? ORDER BY is_default DESC, name LIMIT 16');
        $gws->execute([$fwId]);
        $gateways = [];
        foreach ($gws->fetchAll(PDO::FETCH_ASSOC) as $g) {
            $status = strtolower((string)$g['status']);
            $gateways[] = ['name' => mb_substr((string)$g['name'], 0, 64),
                'status' => match (true) { in_array($status, ['online', 'up', 'none'], true) => 'up', in_array($status, ['down', 'offline'], true) => 'down',
                                           in_array($status, ['loss', 'delay', 'delay+loss', 'degraded'], true) => 'degraded', default => null },
                'latency_ms' => $g['latency_ms'] !== null ? (float)$g['latency_ms'] : null,
                'loss_pct' => $g['loss_percent'] !== null ? min(100.0, max(0.0, (float)$g['loss_percent'])) : null];
        }
        $sys = db()->prepare('SELECT memory_percent, disk_percent FROM firewall_system_stats WHERE firewall_id = ? ORDER BY recorded_at DESC LIMIT 1');
        $sys->execute([$fwId]);
        $s = $sys->fetch(PDO::FETCH_ASSOC) ?: [];
        $pct = fn($v) => $v === null ? null : min(100.0, max(0.0, (float)$v));
        return [
            'schema' => 'opnmgr.firewall.health/1', 'firewall' => connect_sync_ref($fw), 'revision' => 1, 'observed_at' => $last ?? time(),
            'connectivity' => connect_sync_connectivity($fw), 'stale' => $stale, 'gateways' => $gateways,
            'cpu_pct' => isset($fw['cpu_percent'], $fw['cpu_at']) && strtotime((string)$fw['cpu_at']) >= time() - 900 ? $pct($fw['cpu_percent']) : null,
            'memory_pct' => $pct($s['memory_percent'] ?? null), 'disk_pct' => $pct($s['disk_percent'] ?? null),
            'ha' => (int)($fw['carp_enabled'] ?? 0) === 1
                ? (in_array(strtolower((string)$fw['carp_state']), ['master', 'backup'], true) ? strtolower((string)$fw['carp_state']) : null)
                : 'standalone',
        ];
    }

    function connect_sync_vpn(int $fwId): ?array
    {
        $fw = connect_sync_firewall($fwId);
        if (!$fw) {
            return null;
        }
        $s = db()->prepare('SELECT id, vpn_type, name, status, latest_handshake, rx_bytes, tx_bytes FROM firewall_vpn_tunnels WHERE firewall_id = ? ORDER BY id LIMIT 200');
        $s->execute([$fwId]);
        $tunnels = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $t) {
            if (!in_array($t['vpn_type'], ['wireguard', 'ipsec', 'openvpn'], true)) {
                continue;
            }
            $st = strtolower((string)$t['status']);
            $tunnels[] = ['id' => 'vpn-' . (int)$t['id'], 'name' => mb_substr((string)$t['name'], 0, 80), 'type' => $t['vpn_type'],
                'status' => match (true) { in_array($st, ['up', 'connected', 'established', 'online'], true) => 'up',
                                           in_array($st, ['down', 'disconnected', 'offline'], true) => 'down', $st === 'idle' => 'idle', default => null },
                'last_handshake_at' => connect_sync_ts($t['latest_handshake']), 'rx_bytes' => $t['rx_bytes'] !== null ? max(0, (int)$t['rx_bytes']) : null,
                'tx_bytes' => $t['tx_bytes'] !== null ? max(0, (int)$t['tx_bytes']) : null, 'business_critical' => null];
        }
        return ['schema' => 'opnmgr.vpn.status/1', 'firewall' => connect_sync_ref($fw), 'revision' => 1, 'observed_at' => time(), 'tunnels' => $tunnels];
    }

    function connect_sync_drift_row(int $fwId): ?array
    {
        $s = db()->prepare('SELECT status, sections_changed, change_count, first_detected_at, last_checked_at FROM config_drift WHERE firewall_id = ? ORDER BY id DESC LIMIT 1');
        $s->execute([$fwId]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function connect_sync_posture(int $fwId): ?array
    {
        $fw = connect_sync_firewall($fwId);
        $inv = connect_sync_inventory($fwId, false);
        if (!$fw || !$inv) {
            return null;
        }
        $drift = connect_sync_drift_row($fwId);
        $exposure = connect_sync_exposure($fwId);
        $controls = [
            // Whether a protection is actually active on the firewall is not proven yet (no deployment read-back for
            // these): unknown, never "fine".
            'ip_reputation_inbound' => null, 'ip_reputation_outbound' => null, 'geoip' => null, 'dns_protection' => null,
            'management_exposure' => $exposure['management_exposure'] ?? null,
            'firmware' => match ($inv['platform']['support_status']) { 'update_available' => 'update_available', 'supported' => 'current', default => null },
            'backup' => $inv['backup']['status'],
            'config_drift' => match ($drift['status'] ?? null) { 'match' => 'in_sync', 'drifted' => 'drifted', default => null },
        ];
        $known = count(array_filter($controls, fn($v) => $v !== null));
        $findings = [];
        if ($controls['firmware'] === 'update_available') {
            $findings[] = ['id' => 'find-' . ($fwId * 10 + 1), 'category' => 'firmware', 'severity' => 'medium', 'title' => 'Firmware update available', 'status' => 'open'];
        }
        if ($controls['backup'] === 'failed' || $controls['backup'] === 'never') {
            $findings[] = ['id' => 'find-' . ($fwId * 10 + 2), 'category' => 'backup', 'severity' => 'high', 'title' => 'No successful configuration backup', 'status' => 'open'];
        }
        if ($controls['config_drift'] === 'drifted') {
            $findings[] = ['id' => 'find-' . ($fwId * 10 + 3), 'category' => 'configuration', 'severity' => 'medium', 'title' => 'Configuration changed outside OPNManager', 'status' => 'open'];
        }
        return ['schema' => 'opnmgr.security.posture/1', 'firewall' => connect_sync_ref($fw), 'revision' => 1, 'assessed_at' => time(),
                'risk_score' => $exposure['risk_score'] ?? null, 'coverage_pct' => round($known / count($controls) * 100, 1), 'controls' => $controls, 'findings' => $findings];
    }

    function connect_sync_drift(int $fwId): ?array
    {
        $fw = connect_sync_firewall($fwId);
        $d = connect_sync_drift_row($fwId);
        if (!$fw || !$d) {
            return null;
        }
        $sections = [];
        foreach (array_slice(array_filter(array_map('trim', preg_split('/[,\n]+/', (string)$d['sections_changed']))), 0, 40) as $sec) {
            $sec = preg_replace('/[^a-z0-9_.-]/', '_', strtolower($sec));
            if ($sec !== '') {
                $sections[] = mb_substr($sec, 0, 60);
            }
        }
        $sec2 = json_decode((string)$d['sections_changed'], true);
        if (is_array($sec2)) {
            $sections = array_slice(array_values(array_filter(array_map(fn($x) => is_string($x) ? mb_substr(preg_replace('/[^a-z0-9_.-]/', '_', strtolower($x)), 0, 60) : null, $sec2))), 0, 40);
        }
        return ['schema' => 'opnmgr.config.drift/1', 'firewall' => connect_sync_ref($fw), 'revision' => 1,
                'detected_at' => connect_sync_ts($d['first_detected_at']) ?? connect_sync_ts($d['last_checked_at']) ?? time(),
                'status' => match ($d['status']) { 'match' => 'in_sync', 'drifted' => 'drifted', default => null },
                'sections_changed' => array_values(array_unique($sections)), 'change_count' => $d['change_count'] !== null ? max(0, (int)$d['change_count']) : null,
                'baseline_at' => null, 'path' => '/config_drift.php?firewall=' . $fwId];
    }
}
