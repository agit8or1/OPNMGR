<?php
/**
 * Seed a test database with a realistic large fleet for performance work (docs/PERFORMANCE.md).
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_perf
 *   DB_NAME=opnsense_fw_test_perf php tests/lib/seed_perf_fleet.php [--firewalls=1000] [--customers=100]
 *                                                                   [--hours=24] [--interval=2] [--event-days=90]
 *                                                                   [--backup-dir=DIR] [--reset]
 *
 * Everything is fake and uses reserved ranges: WAN addresses in 198.18.0.0/15 (RFC 2544 benchmarking), peers in the
 * TEST-NETs (RFC 5737), IPv6 in 2001:db8::/32 (RFC 3849), names under example.net (RFC 2606). Rows are tagged so
 * --reset removes only what this script made: customers named "perf-cust-*", firewalls named "perf-fw-*", users
 * named "perf-*".
 *
 * Per firewall: the current-state rows a check-in maintains (agent row, 2 gateways, 3 VPN tunnels, 20 services,
 * 4 certificates, DNS health, package updates, a CARP VIP on 10%), tags, and history at the agent's cadence
 * (--interval minutes over --hours): system stats, traffic, latency and the per-check-in system log line. Plus
 * gateway/VPN events (four a day each over --event-days, neither table is pruned), alert incidents, audit entries, completed commands, backups and block telemetry.
 *
 * Backups: every firewall's backup rows point at its own config.xml under --backup-dir (default: a directory in the
 * system temp dir named after the database), a copy of tests/fixtures/configs/opnsense-26.7-home-sanitized.xml with
 * the firewall's own hostname, WireGuard tunnel network and peer name. One firewall in 50 has no file (an upload that never arrived). The VPN configuration cache
 * is then filled the way cron/vpn_topology_refresh.php fills it, so pages see the steady state.
 *
 * Also creates two users for scoped benchmarks: perf-admin (admin) and perf-tech (technician scoped to 3 customers).
 * Prints their ids as JSON on the last line.
 *
 * --reset removes a previous seed first; --reset-only only removes it. Removal leaves the shipped security profiles in
 * place (published), as an installation would have them; recreate the database for a clean slate.
 *
 * Refuses any database not named opnsense_fw_test*.
 */
$opt = getopt('', ['firewalls::', 'customers::', 'hours::', 'interval::', 'event-days::', 'backup-dir::', 'reset', 'reset-only', 'quiet']);
$N = max(1, (int)($opt['firewalls'] ?? 1000));
$C = max(1, min($N, (int)($opt['customers'] ?? 100)));
$hours = max(0, (int)($opt['hours'] ?? 24));
$interval = max(1, (int)($opt['interval'] ?? 2));
$quiet = isset($opt['quiet']);

$name = getenv('DB_NAME');
if ($name === false || strpos($name, 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: DB_NAME must name a test database (opnsense_fw_test*).\n");
    exit(2);
}
require_once dirname(__DIR__, 2) . '/inc/bootstrap_agent.php';
if ((string)db()->query('SELECT DATABASE()')->fetchColumn() !== $name) {
    fwrite(STDERR, "Refusing: connected to a different database than DB_NAME.\n");
    exit(2);
}
$pdo = db();
$t0 = microtime(true);
$say = function (string $m) use ($quiet, $t0) { if (!$quiet) { printf("[%6.1fs] %s\n", microtime(true) - $t0, $m); } };

/** Remove a previous seed (only rows this script made). */
function perf_seed_reset(PDO $pdo): void
{
    $ids = $pdo->query("SELECT id FROM firewalls WHERE hostname LIKE 'perf-fw-%'")->fetchAll(PDO::FETCH_COLUMN);
    if ($ids) {
        $in = implode(',', array_map('intval', $ids));
        // Tables without ON DELETE CASCADE to firewalls.
        foreach (['firewall_latency', 'system_logs', 'audit_log', 'alert_history', 'alert_incidents', 'firewall_commands', 'backups',
                  'firewall_gateway_events', 'firewall_vpn_events', 'firewall_block_daily', 'firewall_block_sources', 'firewall_block_ports',
                  'firewall_package_updates', 'firewall_dns_health', 'firewall_tags', 'firewall_vulnerable_packages', 'agent_request_nonces',
                  'firewall_gateways', 'firewall_vpn_tunnels', 'firewall_services', 'firewall_certificates', 'firewall_carp',
                  'firewall_system_stats', 'firewall_traffic_stats', 'firewall_agents', 'vpn_config_cache', 'vpn_activity',
                  'firewall_wan_interfaces', 'exposure_assessments'] as $t) {
            $pdo->exec("DELETE FROM {$t} WHERE firewall_id IN ({$in})");
        }
        foreach (['policy_exceptions', 'policy_firewall_state', 'policy_deployment_targets'] as $t) {
            try { $pdo->exec("DELETE FROM {$t} WHERE firewall_id IN ({$in})"); } catch (Throwable $e) {}
        }
        $pdo->exec("DELETE e FROM alert_incident_events e LEFT JOIN alert_incidents i ON i.id = e.incident_id WHERE i.id IS NULL");
        $pdo->exec("DELETE FROM policy_assignments WHERE scope_type = 'firewall' AND scope_id IN ({$in})");
        $pdo->exec("DELETE FROM firewalls WHERE id IN ({$in})");
    }
    $pdo->exec("DELETE a FROM policy_assignments a JOIN customers c ON c.id = a.scope_id WHERE a.scope_type = 'customer' AND c.name LIKE 'perf-cust-%'");
    $pdo->exec("DELETE a FROM policy_assignments a JOIN sites s ON s.id = a.scope_id JOIN customers c ON c.id = s.customer_id
                 WHERE a.scope_type = 'site' AND c.name LIKE 'perf-cust-%'");
    $pdo->exec("DELETE FROM tags WHERE name LIKE 'perf-%'");
    $pdo->exec("DELETE v FROM security_feed_versions v JOIN security_feed_providers p ON p.id = v.provider_id WHERE p.slug = 'perf-feed'");
    $pdo->exec("DELETE FROM security_feed_providers WHERE slug = 'perf-feed'");
    $pdo->exec("DELETE u FROM user_customer_scopes u JOIN users x ON x.id = u.user_id WHERE x.username LIKE 'perf-%'");
    $pdo->exec("DELETE FROM users WHERE username LIKE 'perf-%'");
    $pdo->exec("DELETE s FROM sites s JOIN customers c ON c.id = s.customer_id WHERE c.name LIKE 'perf-cust-%'");
    $pdo->exec("DELETE FROM customers WHERE name LIKE 'perf-cust-%'");
}

if (isset($opt['reset']) || isset($opt['reset-only'])) {
    perf_seed_reset($pdo);
    $say('previous seed removed');
    if (isset($opt['reset-only'])) {
        exit(0);
    }
} elseif ((int)$pdo->query("SELECT COUNT(*) FROM firewalls WHERE hostname LIKE 'perf-fw-%'")->fetchColumn() > 0) {
    fwrite(STDERR, "A seed already exists; pass --reset to replace it.\n");
    exit(1);
}

// A numbers table for set-based inserts (a temporary table may be referenced once per statement, which is all we need).
$samples = $hours * 60 / $interval;
$seqMax = max($N, (int)$samples, 4 * max(1, (int)($opt['event-days'] ?? 90)), 1000);
$pdo->exec('CREATE TEMPORARY TABLE tmp_perf_seq (n INT NOT NULL PRIMARY KEY) ENGINE=InnoDB');
for ($i = 0; $i < $seqMax; $i += 5000) {
    $pdo->exec('INSERT INTO tmp_perf_seq (n) VALUES (' . implode('),(', range($i, min($seqMax, $i + 5000) - 1)) . ')');
}

// Customers, two sites each, tags.
$pdo->beginTransaction();
$cust = [];
$site = [];
$ci = $pdo->prepare('INSERT INTO customers (name, code, is_active, timezone) VALUES (?, ?, 1, "America/New_York")');
$si = $pdo->prepare('INSERT INTO sites (customer_id, name, code, is_active) VALUES (?, ?, ?, 1)');
for ($c = 0; $c < $C; $c++) {
    $ci->execute([sprintf('perf-cust-%03d', $c), sprintf('PC%03d', $c)]);
    $cust[$c] = (int)$pdo->lastInsertId();
    foreach (['hq', 'branch'] as $k => $s) {
        $si->execute([$cust[$c], "perf-{$s}-{$c}", sprintf('PS%03d%d', $c, $k)]);
        $site[$c][$k] = (int)$pdo->lastInsertId();
    }
}
$tags = [];
foreach (['prod', 'branch', 'retail', 'lab', 'ha', 'vip', 'legacy', 'pci', 'remote', 'core'] as $t) {
    $pdo->prepare('INSERT INTO tags (name, color) VALUES (?, "#336699")')->execute(["perf-{$t}"]);
    $tags[] = (int)$pdo->lastInsertId();
}

// Firewalls.
$fi = $pdo->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, wan_ip, lan_ip, ipv6_address, status, customer_id, site_id,
        last_checkin, version, opnsense_version, current_version, agent_version, uptime, latitude, longitude, platform_family, platform_verified_at,
        agent_signing_supported, api_key_confirmed, checkin_interval, wan_interfaces, cpu_percent, cpu_cores, cpu_at, last_backup_at, last_backup_status,
        enrolled_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW() - INTERVAL ? SECOND, ?, ?, ?, ?, ?, ?, ?, "opnsense", NOW(), 1, 1, 120, "igc0", ?, 4, NOW(),
        NOW() - INTERVAL ? HOUR, "ok", NOW() - INTERVAL ? DAY)');
$fws = [];
for ($i = 0; $i < $N; $i++) {
    $c = intdiv($i * $C, $N);
    $r = $i % 20;
    [$status, $ago] = $r === 0 ? ['offline', 3600 * (1 + $i % 72)] : ($r === 1 ? ['online', 900] : ['online', $i % 120]);
    $wan = sprintf('198.%d.%d.%d', 18 + intdiv($i, 65024), intdiv($i, 254) % 256, $i % 254 + 1);
    $ver = ['26.1.9', '26.7.11', '26.7.11', '26.7.11', '25.7.3'][$i % 5];
    $fi->execute([sprintf('perf-fw-%04d.c%03d.example.net', $i, $c), hash('sha256', "perf-hw-{$i}"), $wan, $wan,
                  sprintf('10.%d.%d.1', intdiv($i, 256) % 256, $i % 256), sprintf('2001:db8:%x::1', $i), $status, $cust[$c], $site[$c][$i % 2], $ago,
                  $ver, $ver, $ver, ['1.9.3', '1.9.3', '1.9.3', '1.9.1'][$i % 4], ($i % 90 + 1) . ' days', 25 + ($i % 200) / 10, -120 + ($i % 500) / 10,
                  ($i * 7) % 100, $i % 30, 30 + $i % 300]);
    $fws[$i] = (int)$pdo->lastInsertId();
}
$pdo->commit();
$say("{$C} customers, " . (2 * $C) . " sites, {$N} firewalls");
$lo = min($fws);
$hi = max($fws);
$range = "f.id BETWEEN {$lo} AND {$hi} AND f.hostname LIKE 'perf-fw-%'";

// Current-state rows (set-based).
$pdo->exec("INSERT INTO firewall_tags (firewall_id, tag_id) SELECT f.id, {$tags[0]} + (f.id % 10) FROM firewalls f WHERE {$range}");
$pdo->exec("INSERT IGNORE INTO firewall_tags (firewall_id, tag_id) SELECT f.id, {$tags[0]} + ((f.id + 3) % 10) FROM firewalls f WHERE {$range} AND f.id % 3 = 0");
$pdo->exec("INSERT INTO firewall_agents (firewall_id, agent_version, agent_type, last_checkin, status, wan_ip, lan_ip, opnsense_version)
            SELECT f.id, f.agent_version, 'primary', f.last_checkin, IF(f.status = 'online', 'online', 'offline'), f.wan_ip, f.lan_ip, f.version
            FROM firewalls f WHERE {$range}");
$pdo->exec("INSERT INTO firewall_gateways (firewall_id, name, interface, address, monitor, status, latency_ms, stddev_ms, loss_percent, is_default, priority)
            SELECT f.id, IF(s.n = 0, 'WAN_DHCP', 'WAN2_GW'), IF(s.n = 0, 'igc0', 'igc2'), CONCAT('203.0.113.', 1 + (f.id + s.n) % 250),
                   CONCAT('192.0.2.', 1 + s.n), IF((f.id + s.n) % 37 = 0, 'down', 'online'), 5 + (f.id % 40), 1.5, IF((f.id + s.n) % 37 = 0, 100, 0),
                   s.n = 0, 255 - s.n
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 2 WHERE {$range}");
$pdo->exec("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, peer, endpoint, status, enabled, latest_handshake, rx_bytes, tx_bytes)
            SELECT f.id, ELT(s.n + 1, 'wireguard', 'ipsec', 'openvpn'), ELT(s.n + 1, 'wg0:example.net_DC', 'con1', 'ovpns1'), CONCAT('peer-', s.n),
                   CONCAT('198.51.100.', 1 + (f.id + s.n) % 250, ':51820'), IF((f.id + s.n) % 13 = 0, 'down', 'up'), 1,
                   IF(s.n = 0, NOW() - INTERVAL (f.id % 100) SECOND, NULL), f.id * 1000, f.id * 700
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 3 WHERE {$range}");
$pdo->exec("INSERT INTO firewall_services (firewall_id, name, description, running, enabled)
            SELECT f.id, ELT(s.n + 1, 'configd', 'cron', 'dhcpd', 'dpinger', 'ntpd', 'openssh', 'pf', 'syslog-ng', 'unbound', 'wireguard',
                   'strongswan', 'openvpn', 'suricata', 'monit', 'lighttpd', 'radvd', 'kea', 'haproxy', 'zabbix_agentd', 'crowdsec'),
                   'service', (f.id + s.n) % 29 <> 0, 1
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 20 WHERE {$range}");
$pdo->exec("INSERT INTO firewall_certificates (firewall_id, refid, name, issuer, subject, cert_type, not_before, not_after, days_remaining, in_use)
            SELECT f.id, CONCAT('perf', s.n), ELT(s.n + 1, 'Web GUI', 'OpenVPN server', 'IPsec', 'Old cert'), 'CN=perf-ca.example.net',
                   CONCAT('CN=fw', f.id, '.example.net'), 'server', NOW() - INTERVAL 300 DAY, NOW() + INTERVAL ((f.id * 7 + s.n * 40) % 400) - 5 DAY,
                   ((f.id * 7 + s.n * 40) % 400) - 5, IF(s.n = 3, NULL, ELT(s.n + 1, 'webgui', 'openvpn', 'ipsec'))
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 4 WHERE {$range}");
$pdo->exec("INSERT INTO firewall_dns_health (firewall_id, ok, response_ms, checks, failing_since, checked_at)
            SELECT f.id, f.id % 50 <> 0, 12, '[]', IF(f.id % 50 = 0, NOW() - INTERVAL 1 HOUR, NULL), NOW() FROM firewalls f WHERE {$range}");
$pdo->exec("INSERT INTO firewall_package_updates (firewall_id, name, current_version, new_version, checked_at)
            SELECT f.id, ELT(s.n + 1, 'opnsense', 'unbound', 'openssl'), '1.0', '1.1', NOW() FROM firewalls f JOIN tmp_perf_seq s ON s.n < f.id % 4 WHERE {$range}");
$pdo->exec("INSERT INTO firewall_carp (firewall_id, vhid, interface, address, state, advskew, advbase)
            SELECT f.id, '1', 'igc1', CONCAT('192.0.2.', 100 + f.id % 100), IF(f.id % 2, 'MASTER', 'BACKUP'), 0, 1 FROM firewalls f WHERE {$range} AND f.id % 10 = 0");
$say('current state: tags, agents, gateways, VPN tunnels, services, certificates, DNS, packages, CARP');

// History at the check-in cadence.
if ($samples > 0) {
    $pdo->exec("INSERT INTO firewall_system_stats (firewall_id, recorded_at, cpu_load_1min, cpu_load_5min, cpu_load_15min, memory_total_mb, memory_used_mb,
                    memory_percent, disk_total_gb, disk_used_gb, disk_percent, cpu_percent)
                SELECT f.id, NOW() - INTERVAL (s.n * {$interval}) MINUTE, 0.4, 0.3, 0.2, 8192, 3000 + (s.n % 500), 37 + (s.n % 5), 120, 30, 25, (f.id + s.n) % 100
                FROM firewalls f JOIN tmp_perf_seq s ON s.n < {$samples} WHERE {$range}");
    $say('system stats');
    $pdo->exec("INSERT INTO firewall_traffic_stats (firewall_id, recorded_at, wan_interface, bytes_in, bytes_out, packets_in, packets_out)
                SELECT f.id, NOW() - INTERVAL (s.n * {$interval}) MINUTE, 'igc0', 1e9 - s.n * 1e5, 5e8 - s.n * 5e4, 1e6, 5e5
                FROM firewalls f JOIN tmp_perf_seq s ON s.n < {$samples} WHERE {$range}");
    $say('traffic stats');
    $pdo->exec("INSERT INTO firewall_latency (firewall_id, latency_ms, measured_at)
                SELECT f.id, 5 + (f.id + s.n) % 30, NOW() - INTERVAL (s.n * {$interval}) MINUTE
                FROM firewalls f JOIN tmp_perf_seq s ON s.n < {$samples} WHERE {$range}");
    $say('latency');
    $pdo->exec("INSERT INTO system_logs (timestamp, level, category, message, firewall_id)
                SELECT NOW() - INTERVAL (s.n * {$interval}) MINUTE, 'INFO', 'agent',
                       CONCAT('Agent checkin: firewall_id=', f.id, ', type=primary, version=1.9.3, wan_ip=', f.wan_ip), f.id
                FROM firewalls f JOIN tmp_perf_seq s ON s.n < {$samples} WHERE {$range}");
    $say('system log (one line per check-in)');
}

// Events and records.
$days = max(1, (int)($opt['event-days'] ?? 90));
$pdo->exec("INSERT INTO firewall_gateway_events (firewall_id, gateway_name, from_status, to_status, latency_ms, loss_percent, occurred_at)
            SELECT f.id, 'WAN_DHCP', IF(s.n % 2, 'down', 'online'), IF(s.n % 2, 'online', 'down'), 20, IF(s.n % 2, 0, 100),
                   NOW() - INTERVAL (s.n * 6 + f.id % 6) HOUR
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 4 * {$days} WHERE {$range}");
$pdo->exec("INSERT INTO firewall_vpn_events (firewall_id, vpn_type, name, from_status, to_status, occurred_at)
            SELECT f.id, 'wireguard', 'wg0:example.net_DC', IF(s.n % 2, 'down', 'up'), IF(s.n % 2, 'up', 'down'), NOW() - INTERVAL (s.n * 6 + f.id % 6) HOUR
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 4 * {$days} WHERE {$range}");
$pdo->exec("INSERT INTO alert_incidents (dedupe_key, dedupe_source, alert_type, object_key, severity, status, firewall_id, customer_id, site_id, title,
                first_seen_at, last_seen_at, resolved_at, occurrence_count)
            SELECT CONCAT('perf:', f.id, ':', s.n), CONCAT('perf:', f.id, ':', s.n), ELT(1 + s.n % 4, 'firewall.offline', 'gateway.down', 'vpn.down', 'cert.expiring'),
                   CONCAT('obj', s.n), ELT(1 + s.n % 3, 'warning', 'critical', 'info'), IF(s.n = 0 AND f.id % 10 = 0, 'open', 'resolved'),
                   f.id, f.customer_id, f.site_id, CONCAT('perf incident ', s.n),
                   NOW() - INTERVAL (s.n * 13) HOUR, NOW() - INTERVAL (s.n * 13) HOUR + INTERVAL 20 MINUTE,
                   IF(s.n = 0 AND f.id % 10 = 0, NULL, NOW() - INTERVAL (s.n * 13) HOUR + INTERVAL 30 MINUTE), 1 + s.n
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 6 WHERE {$range}");
$pdo->exec("INSERT INTO alert_history (alert_level, alert_type, firewall_id, subject, message, notification_method, sent_at, status)
            SELECT 'warning', 'gateway.down', f.id, 'perf alert', 'perf alert body', 'email', NOW() - INTERVAL (s.n * 11) HOUR, 'sent'
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 3 WHERE {$range}");
$pdo->exec("INSERT INTO audit_log (occurred_at, actor_type, username, source_ip, action, object_type, object_id, firewall_id, customer_id, site_id, success, message)
            SELECT NOW() - INTERVAL (s.n * 3 + f.id % 3) HOUR, IF(s.n % 3, 'agent', 'user'), IF(s.n % 3, NULL, 'perf-admin'), '192.0.2.10',
                   ELT(1 + s.n % 4, 'command.queue', 'firewall.view', 'backup.create', 'config.change'), 'firewall', f.id, f.id, f.customer_id, f.site_id, 1, 'perf'
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 20 WHERE {$range}");
$pdo->exec("INSERT INTO firewall_commands (firewall_id, command, command_type, description, status, created_at, sent_at, completed_at, result, action, is_raw, risk_level)
            SELECT f.id, 'perf', 'action', 'perf command', 'completed', NOW() - INTERVAL (s.n * 6) HOUR, NOW() - INTERVAL (s.n * 6) HOUR,
                   NOW() - INTERVAL (s.n * 6) HOUR + INTERVAL 2 MINUTE, 'ok', ELT(1 + s.n % 3, 'backup_config', 'run_speedtest', 'refresh_status'), 0, 'LOW'
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 20 WHERE {$range}");
$backupDir = rtrim((string)($opt['backup-dir'] ?? (sys_get_temp_dir() . '/opnmgr-perf-backups-' . $name)), '/');
if (!is_dir($backupDir) && !mkdir($backupDir, 0700, true)) {
    fwrite(STDERR, "Cannot create {$backupDir}\n");
    exit(1);
}
$fixture = (string)file_get_contents(dirname(__DIR__) . '/fixtures/configs/opnsense-26.7-home-sanitized.xml');
foreach ($fws as $i => $id) {
    if ($id % 50 !== 7) {
        // Each firewall its own hostname, WireGuard tunnel network and peer name, as a real fleet has.
        $xml = preg_replace('~<hostname>[^<]*</hostname>~', sprintf('<hostname>perf-fw-%04d</hostname>', $i), $fixture, 1);
        $xml = str_replace(['10.10.50.', 'fw.example.net'], [sprintf('10.%d.%d.', 100 + intdiv($i, 256) % 150, $i % 256), sprintf('vpn-%04d.example.net', $i)], $xml);
        file_put_contents("{$backupDir}/perf-{$id}.xml", $xml);
    }
}
$pdo->prepare("INSERT INTO backups (firewall_id, backup_file, description, created_at, uploaded_at, backup_type, file_size, storage_path, checksum_sha256, validated)
            SELECT f.id, CONCAT('perf-', f.id, '-', s.n, '.xml'), 'perf', NOW() - INTERVAL s.n DAY, NOW() - INTERVAL s.n DAY, 'automated', ?,
                   CONCAT(?, '/perf-', f.id, '.xml'), SHA2(CONCAT(f.id, '-', s.n), 256), 1
            FROM firewalls f JOIN tmp_perf_seq s ON s.n < 14 WHERE {$range}")->execute([strlen($fixture), $backupDir]);
$pdo->exec("INSERT INTO firewall_block_daily (firewall_id, day, template_id, obj_key, packets, bytes, log_hits)
            SELECT f.id, CURDATE() - INTERVAL s.n DAY, 0, 'perf', 1000 + f.id, 64000, 100 FROM firewalls f JOIN tmp_perf_seq s ON s.n < 7 WHERE {$range}");
$pdo->exec("INSERT INTO firewall_block_sources (firewall_id, day, address, direction, template_id, obj_key, hits, last_seen_at, country)
            SELECT f.id, CURDATE(), CONCAT('203.0.113.', 1 + s.n), 'in', 0, 'perf', 10 + s.n, NOW(), 'ZZ' FROM firewalls f JOIN tmp_perf_seq s ON s.n < 10 WHERE {$range}");
$say('events: gateway/VPN transitions, incidents, alert history, audit, commands, backups, block telemetry');

// Users: an admin and a technician scoped to three customers.
$pdo->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES ("perf-admin", "x", "admin", 1, "JBSWY3DPEHPK3PXP")')->execute();
$admin = (int)$pdo->lastInsertId();
$pdo->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES ("perf-tech", "x", "technician", 1, "JBSWY3DPEHPK3PXP")')->execute();
$tech = (int)$pdo->lastInsertId();
$scoped = array_slice($cust, 0, 3);
foreach ($scoped as $c) {
    $pdo->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$tech, $c]);
}
$pdo->exec('DROP TEMPORARY TABLE tmp_perf_seq');

// Security profiles: the shipped "standard" profile published (it needs one enabled feed, a fake one here) and assigned
// to every other customer, so Security Center resolves real assignments.
require_once dirname(__DIR__, 2) . '/inc/policy/policy.php';
require_once dirname(__DIR__, 2) . '/inc/security/profiles.php';
require_once dirname(__DIR__, 2) . '/inc/security/feeds.php';
$pdo->prepare("INSERT INTO security_feed_providers (slug, name, builtin, redistribution, list_kind, data_types, enabled, category, risk, source_url, last_success_at)
               VALUES ('perf-feed', 'perf-feed', 0, 'own_terms', 'block', 'ipv4,ipv6', 1, 'reputation', 'high', 'https://feeds.example.org/perf', NOW())")->execute();
$feedId = (int)$pdo->lastInsertId();
$feedText = security_feed_serialize(['192.0.2.66' => null, '198.51.100.66' => null]);
$pdo->prepare('INSERT INTO security_feed_versions (provider_id, version, status, entry_count, sha256, data, fetched_at, activated_at)
               VALUES (?, 1, "active", 2, ?, ?, NOW(), NOW())')->execute([$feedId, hash('sha256', $feedText), gzcompress($feedText)]);
security_profiles_ensure_builtin();
$assigned = 0;
foreach (security_profile_list() as $p) {
    if ($p['builtin'] === 'standard' && (security_profile_published((int)$p['id']) || (security_profile_publish((int)$p['id'])['ok'] ?? false))) {
        foreach ($cust as $c => $cid) {
            if ($c % 2 === 0) { $assigned += security_profile_assign((int)$p['id'], 'customer', $cid)['ok'] ? 1 : 0; }
        }
    }
}
$say("security profile \"standard\" assigned to {$assigned} customers");

// Steady state of the VPN configuration cache, as cron/vpn_topology_refresh.php leaves it.
require_once dirname(__DIR__, 2) . '/inc/vpn/vpn.php';
$cached = 0;
foreach ($fws as $id) {
    $cached += vpn_config_slice($id)['ok'] ? 1 : 0;
}
$say("VPN configuration cache: {$cached} of {$N} firewalls (backups in {$backupDir})");
$pdo->query('ANALYZE TABLE firewalls, firewall_system_stats, firewall_traffic_stats, firewall_latency, system_logs, audit_log, alert_incidents,
                firewall_commands, backups, firewall_gateway_events, firewall_vpn_events')->fetchAll();
$counts = [];
foreach (['firewalls', 'firewall_system_stats', 'firewall_traffic_stats', 'firewall_latency', 'system_logs', 'audit_log', 'alert_incidents',
          'firewall_commands', 'backups', 'firewall_services'] as $t) {
    $counts[$t] = (int)$pdo->query("SELECT COUNT(*) FROM {$t}")->fetchColumn();
}
$say('done: ' . json_encode($counts));
echo json_encode(['admin_id' => $admin, 'tech_id' => $tech, 'tech_customers' => $scoped, 'firewall_ids' => [$lo, $hi], 'counts' => $counts]), "\n";
