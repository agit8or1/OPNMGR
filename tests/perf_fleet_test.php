<?php
/**
 * Seeded-fleet performance guards (performance review 2026-12-15, docs/PERFORMANCE.md).
 *
 * Seeds a fleet with tests/lib/seed_perf_fleet.php (customers, sites, current state, two hours of telemetry, security
 * profiles, backups with real configuration files) at two sizes and proves, by statement counts:
 *   - an agent check-in sends the same number of statements for 5 and for 40 services (one upsert per section);
 *   - Security Center sends the same number of statements for 100 and 300 firewalls, and still shows each user only
 *     the firewalls of their customers;
 *   - the profile resolution used there (security_profiles_for_firewalls) equals security_profile_for_firewall() per
 *     firewall, with customer, site and firewall assignments and whole-template exceptions;
 *   - the alert evaluation stays under a per-firewall statement budget, and the agent health monitor does not grow
 *     with the fleet;
 *   - the VPN role prefetch (which reads only part of each cached slice) gives the same roles as collecting each device;
 *   - migration 0080's indexes exist and the age-based prune queries use them.
 * Ceilings are measured values plus headroom; raise one only with a reason in the commit message.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/perf_fleet_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/security/profiles.php';
require_once TEST_ROOT . '/inc/vpn/vpn.php';
require_once TEST_ROOT . '/inc/vpn/alerts.php';
require_once TEST_ROOT . '/tests/lib/vpn_topology_reference.php';
require_once TEST_ROOT . '/tests/lib/vpn_random_fleet.php';

const PF_CHECKIN_MAX = 65;        // this suite's agent 1.9 check-in; measured 52 (the per-object upserts are one statement each)
const PF_SECCENTER_MAX = 40;      // Security Center; measured 24 at 100 and at 300 firewalls (5 more per firewall before)
const PF_EVAL_PER_FW_MAX = 30;    // cron/evaluate_alerts.php statements per firewall; measured 18.9 at 300 (64 at 1,000 before)
const PF_MONITOR_MAX = 15;        // scripts/monitor_agent_health.php; measured 5 (one more per firewall before)
// VPN topology matching work per endpoint (vpn.topology_scale; operation counts, not time, so a shared runner cannot
// make them flap). Seeded fleet: measured 0 pairs scored and 0.65 index lookups per endpoint at 100 and at 300
// firewalls (the old code scored every pair of WireGuard endpoints: 4,753 at 100, 43,071 at 300). Hub and spoke:
// 4.5 pairs scored (each spoke against the nine tunnel ends of its hub) and 2.3 lookups per endpoint at 300 and 1,000.
const PF_VPN_SCORED_PER_EP_MAX = 6;
const PF_VPN_PROBES_PER_EP_MAX = 4;

$TMP = sys_get_temp_dir() . '/opnmgr-perffleet-' . getmypid();
@mkdir($TMP, 0700, true);
$hadProfiles = (int)db()->query('SELECT COUNT(*) FROM security_profiles')->fetchColumn() > 0;
$hadFeedsEnabled = db()->query('SELECT id FROM security_feed_providers WHERE enabled = 1')->fetchAll(PDO::FETCH_COLUMN);
$seeder = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/tests/lib/seed_perf_fleet.php');
register_shutdown_function(function () use ($seeder, $TMP, $hadProfiles) {
    exec($seeder . ' --reset-only --quiet 2>&1');
    if (!$hadProfiles) {
        // The shipped profiles did not exist before this suite: remove them and their policy rows again.
        foreach (db()->query('SELECT id, template_id FROM security_profiles')->fetchAll(PDO::FETCH_ASSOC) as $p) {
            foreach (['policy_deployments', 'policy_template_revisions', 'policy_assignments', 'policy_variable_values', 'policy_exceptions', 'policy_firewall_state'] as $tb) {
                db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$p['template_id']);
            }
            db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$p['template_id']);
        }
        db()->exec('DELETE FROM security_profile_revisions');
        db()->exec('DELETE FROM security_profiles');
    }
    exec('rm -rf ' . escapeshellarg($TMP));
});

/** Seed a fleet of $n firewalls (replacing an earlier seed); returns the seeder's JSON summary. */
function pf_seed(int $n): array
{
    global $seeder, $TMP;
    $out = [];
    exec($seeder . " --firewalls={$n} --customers=" . max(3, intdiv($n, 10)) . ' --hours=2 --event-days=7 --reset --quiet --backup-dir='
         . escapeshellarg("{$TMP}/backups") . ' 2>&1', $out, $rc);
    $json = json_decode((string)end($out), true);
    if ($rc !== 0 || !is_array($json)) {
        fwrite(STDERR, "seeding failed:\n" . implode("\n", $out) . "\n");
        exit(1);
    }
    return $json;
}

/** Run an endpoint with profiling (statements on the request's connection). */
function pf_call(string $script, array $opt): array
{
    $f = tempnam(sys_get_temp_dir(), 'opnmgr-pf');
    putenv('OPNMGR_TEST_PROFILE_FILE=' . $f);
    $r = call_endpoint($script, $opt);
    putenv('OPNMGR_TEST_PROFILE_FILE');
    $p = json_decode((string)@file_get_contents($f), true) ?: ['statements' => -1, 'ms' => 0, 'peak_mb' => 0];
    @unlink($f);
    return [$r, $p];
}

function pf_session(int $id, string $role): array
{
    return ['user_id' => $id, 'username' => 'perf-' . $role, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('p', 64)];
}

// --- Seeded at 100, then 300 --------------------------------------------------------------------------------------
$counts = [];
foreach ([100, 300] as $n) {
    $seed = pf_seed($n);
    $admin = pf_session((int)$seed['admin_id'], 'admin');
    pf_call('security_center.php', ['method' => 'GET', 'session' => $admin]);   // warm request-independent caches
    [$r, $p] = pf_call('security_center.php', ['method' => 'GET', 'session' => $admin]);
    $counts[$n] = ['seccenter' => $p['statements'], 'status' => $r['status']];
    pf_call('scripts/monitor_agent_health.php', ['method' => 'GET']);   // the first run marks the silent firewalls offline
    [, $p] = pf_call('scripts/monitor_agent_health.php', ['method' => 'GET']);
    $counts[$n]['monitor'] = $p['statements'];
    printf("  %d firewalls: security_center %d statements (%.0f ms), monitor_agent_health %d\n", $n, $counts[$n]['seccenter'], $p['ms'], $counts[$n]['monitor']);

    // VPN topology on the seeded fleet: the indexed matching and diagnostics equal the old pairwise code
    // (tests/lib/vpn_topology_reference.php) byte for byte, and the matching work is counted.
    $devs = vpn_collect_devices();
    $pairings = vpn_pairings_load();
    $vst = null;
    $t0 = microtime(true);
    $topoNew = vpn_build_topology($devs, $pairings, ['now' => 1800000000], $vst);
    $findNew = vpn_diagnose($topoNew, $devs, ['now' => 1800000000]);
    $msNew = (microtime(true) - $t0) * 1000;
    $t0 = microtime(true);
    $topoOld = vpn_ref_build_topology($devs, $pairings, ['now' => 1800000000]);
    $findOld = vpn_ref_diagnose($topoOld, $devs, ['now' => 1800000000]);
    $msOld = (microtime(true) - $t0) * 1000;
    $counts[$n]['vpn'] = $vst + ['devices' => count($devs), 'same_topology' => json_encode($topoNew) === json_encode($topoOld),
        'same_findings' => json_encode($findNew) === json_encode($findOld), 'tunnels' => count($topoNew['tunnels'])];
    printf("  %d firewalls: VPN topology + findings %.0f ms (old code %.0f ms); %d endpoints, %d candidate pairs, %d scored, %d index lookups\n",
        $n, $msNew, $msOld, $vst['endpoints'], $vst['candidates'], $vst['scored'], $vst['probes']);
}

T::group('Security Center');
T::ok($counts[100]['status'] === 200 && $counts[300]['status'] === 200, 'renders at both fleet sizes');
T::ok($counts[100]['seccenter'] > 0 && $counts[100]['seccenter'] === $counts[300]['seccenter'],
      "statement count does not grow with the fleet ({$counts[100]['seccenter']} at 100, {$counts[300]['seccenter']} at 300)");
T::ok($counts[300]['seccenter'] <= PF_SECCENTER_MAX, 'at most ' . PF_SECCENTER_MAX . " statements ({$counts[300]['seccenter']})");

// Scope: a technician sees the firewalls of their three customers and no other.
$techId = (int)$seed['tech_id'];
$techCust = array_map('intval', $seed['tech_customers']);
[$r] = pf_call('security_center.php', ['method' => 'GET', 'session' => pf_session($techId, 'technician')]);
$inScope = db()->query('SELECT hostname FROM firewalls WHERE customer_id IN (' . implode(',', $techCust) . ')')->fetchAll(PDO::FETCH_COLUMN);
$outScope = db()->query("SELECT hostname FROM firewalls WHERE hostname LIKE 'perf-fw-%' AND customer_id NOT IN (" . implode(',', $techCust) . ')')->fetchAll(PDO::FETCH_COLUMN);
T::ok($r['status'] === 200 && $inScope && !array_filter($inScope, fn($h) => !str_contains($r['body'], $h)), 'a technician sees every firewall of their customers (' . count($inScope) . ')');
T::ok($outScope && !array_filter($outScope, fn($h) => str_contains($r['body'], $h)), 'and none of the other ' . count($outScope) . ' firewalls');

// Batched profile resolution equals the per-firewall one, including site and firewall assignments and exceptions.
$prof = [];
foreach (security_profile_list() as $p) { $prof[$p['builtin']] = (int)$p['id']; }
if (!security_profile_published($prof['monitor'])) { security_profile_publish($prof['monitor']); }
$cust0 = (int)db()->query("SELECT id FROM customers WHERE name = 'perf-cust-000'")->fetchColumn();
$fwC0 = array_map('intval', db()->query("SELECT id FROM firewalls WHERE customer_id = {$cust0} ORDER BY id")->fetchAll(PDO::FETCH_COLUMN));
$site1 = (int)db()->query("SELECT s.id FROM sites s JOIN customers c ON c.id = s.customer_id WHERE c.name = 'perf-cust-001' ORDER BY s.id LIMIT 1")->fetchColumn();
$a1 = security_profile_assign($prof['monitor'], 'firewall', $fwC0[0]);     // excepts "standard" (customer) on that firewall
$a2 = security_profile_assign($prof['monitor'], 'site', $site1);
$fwRows = db()->query("SELECT id, customer_id, site_id FROM firewalls WHERE hostname LIKE 'perf-fw-%' ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
$batch = security_profiles_for_firewalls($fwRows);
$diff = 0;
$kinds = [];
foreach ($fwRows as $fw) {
    $one = security_profile_for_firewall($fw);
    if ($one != $batch[(int)$fw['id']]) { $diff++; }
    $kinds[$one ? ($one['builtin'] . '@' . $one['assignment']['scope_type']) : 'none'] = true;
}
ksort($kinds);
T::ok(!empty($a1['ok']) && !empty($a2['ok']) && count($kinds) >= 4, 'assignments at customer, site and firewall scope and unassigned firewalls (' . implode(', ', array_keys($kinds)) . ')');
T::eq(0, $diff, 'security_profiles_for_firewalls() equals security_profile_for_firewall() for all ' . count($fwRows) . ' firewalls');

// --- Agent check-in -----------------------------------------------------------------------------------------------
T::group('Agent check-in');
$restore = test_set_agent_auth_mode('require_signed');
$key = opnmgr_random_secret(32);
$sec = opnmgr_random_secret(32);
$ck = db()->query("SELECT id, hardware_id FROM firewalls WHERE hostname LIKE 'perf-fw-%' ORDER BY id LIMIT 1 OFFSET 1")->fetch(PDO::FETCH_ASSOC);
db()->prepare('UPDATE firewalls SET agent_api_key = ?, agent_api_secret = ?, api_key_confirmed = 1, api_key_issued_at = NOW(), agent_signing_supported = 1 WHERE id = ?')
    ->execute([opnmgr_encrypt($key), opnmgr_encrypt($sec), $ck['id']]);
$checkin = function (int $services) use ($ck, $key, $sec) {
    $svc = [];
    for ($i = 0; $i < $services; $i++) { $svc[] = ['name' => "svc{$i}", 'description' => 'service', 'running' => true, 'enabled' => true]; }
    $certs = [];
    for ($i = 0; $i < max(1, intdiv($services, 5)); $i++) { $certs[] = ['refid' => "c{$i}", 'name' => "cert {$i}", 'not_after' => '2027-06-01 00:00:00', 'in_use' => 'webgui']; }
    $body = json_encode(['firewall_id' => (int)$ck['id'], 'hardware_id' => $ck['hardware_id'], 'agent_version' => '1.9.3', 'wan_ip' => '198.18.0.2',
        'opnsense_version' => '26.7.11', 'uptime' => '3 days', 'reboot_required' => 0,
        'system_stats' => ['cpu_load_1min' => 0.3, 'memory_percent' => 37, 'disk_percent' => 25],
        'traffic_stats' => ['interface' => 'igc0', 'bytes_in' => 1000, 'bytes_out' => 500],
        'latency_stats' => ['average_latency' => 12.5],
        'platform' => ['family' => 'opnsense', 'edition' => 'community', 'os_version' => '26.7.11'],
        'health' => ['gateways' => [['name' => 'WAN_DHCP', 'status' => 'online', 'delay' => 5], ['name' => 'WAN2_GW', 'status' => 'online', 'delay' => 9]],
                     'vpn' => [['type' => 'wireguard', 'name' => 'wg0:example.net_DC', 'status' => 'up', 'latest_handshake' => time() - 30], ['type' => 'ipsec', 'name' => 'con1', 'status' => 'up']],
                     'services' => $svc, 'certificates' => $certs, 'cpu' => ['percent' => 12, 'cores' => 4], 'dns' => ['ok' => true, 'ms' => 12]]]);
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    return pf_call('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $nonce,
        'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $sec)]]);
};
$checkin(5);
[$r5, $p5] = $checkin(5);
$checkin(40);
[$r40, $p40] = $checkin(40);
$restore();
printf("  check-in: %d statements with 5 services, %d with 40\n", $p5['statements'], $p40['statements']);
$stored = (int)db()->query('SELECT COUNT(*) FROM firewall_services WHERE firewall_id = ' . (int)$ck['id'])->fetchColumn();
$certsStored = (int)db()->query('SELECT COUNT(*) FROM firewall_certificates WHERE firewall_id = ' . (int)$ck['id'])->fetchColumn();
T::ok(($r5['json']['success'] ?? false) && ($r40['json']['success'] ?? false), 'signed check-ins succeed');
T::ok($stored === 40 && $certsStored === 8, "every service and certificate is stored ({$stored} services, {$certsStored} certificates)");
// No growth with the number of services and certificates. Since 3.125.0 a check-in writes its log line only on a
// change or hourly, so one check-in can carry one statement more or less than another: allow exactly that one.
T::ok($p5['statements'] > 0 && abs($p40['statements'] - $p5['statements']) <= 1,
      "statements do not grow with the number of services and certificates ({$p5['statements']} with 5, {$p40['statements']} with 40)");
T::ok($p40['statements'] <= PF_CHECKIN_MAX, 'a full check-in sends at most ' . PF_CHECKIN_MAX . " statements ({$p40['statements']})");
$checkin(5);   // services that are no longer reported are removed, as before
T::eq(5, (int)db()->query('SELECT COUNT(*) FROM firewall_services WHERE firewall_id = ' . (int)$ck['id'])->fetchColumn(), 'services the agent stops reporting are removed');

// --- Background jobs ----------------------------------------------------------------------------------------------
T::group('Background jobs');
T::ok($counts[100]['monitor'] > 0 && $counts[100]['monitor'] === $counts[300]['monitor'] && $counts[300]['monitor'] <= PF_MONITOR_MAX,
      "the agent health monitor does not grow with the fleet ({$counts[100]['monitor']} at 100, {$counts[300]['monitor']} at 300)");
$fleetN = (int)db()->query('SELECT COUNT(*) FROM firewalls')->fetchColumn();
pf_call('cron/evaluate_alerts.php', ['method' => 'GET']);   // first run opens the incidents; the second is the steady state
[$r, $p] = pf_call('cron/evaluate_alerts.php', ['method' => 'GET']);
$perFw = $p['statements'] / max(1, $fleetN);
printf("  evaluate_alerts: %d statements for %d firewalls (%.1f per firewall), %.0f ms\n", $p['statements'], $fleetN, $perFw, $p['ms']);
$open = (int)db()->query("SELECT COUNT(*) FROM alert_incidents i JOIN firewalls f ON f.id = i.firewall_id WHERE f.hostname LIKE 'perf-fw-%' AND i.status = 'open'")->fetchColumn();
T::ok($p['statements'] > 0 && $open > 0, "the evaluation runs and keeps incidents open ({$open})");
T::ok($perFw <= PF_EVAL_PER_FW_MAX, sprintf('at most %d statements per firewall (%.1f)', PF_EVAL_PER_FW_MAX, $perFw));
// A condition that clears is still resolved: stop one service that is reported, evaluate, start it, evaluate.
$svcFw = (int)db()->query("SELECT s.firewall_id FROM firewall_services s JOIN firewalls f ON f.id = s.firewall_id
                            WHERE f.hostname LIKE 'perf-fw-%' AND f.status = 'online' AND f.last_checkin > NOW() - INTERVAL 10 MINUTE
                              AND s.name = 'unbound' AND s.running = 1 AND s.enabled = 1
                            ORDER BY s.firewall_id LIMIT 1")->fetchColumn();
db()->prepare("UPDATE firewall_services SET running = 0 WHERE firewall_id = ? AND name = 'unbound'")->execute([$svcFw]);
pf_call('cron/evaluate_alerts.php', ['method' => 'GET']);
$st = fn() => db()->query("SELECT status FROM alert_incidents WHERE firewall_id = {$svcFw} AND alert_type = 'service.stopped' AND object_key = 'unbound' ORDER BY id DESC LIMIT 1")->fetchColumn();
$opened = $st();
db()->prepare("UPDATE firewall_services SET running = 1 WHERE firewall_id = ? AND name = 'unbound'")->execute([$svcFw]);
pf_call('cron/evaluate_alerts.php', ['method' => 'GET']);
T::ok($opened === 'open' && $st() === 'resolved', "a stopped service opens an incident and its restart resolves it ({$opened}, then " . $st() . ')');

// --- VPN roles ----------------------------------------------------------------------------------------------------
T::group('VPN roles');
$ids = array_map('intval', db()->query("SELECT DISTINCT t.firewall_id FROM firewall_vpn_tunnels t JOIN firewalls f ON f.id = t.firewall_id WHERE f.hostname LIKE 'perf-fw-%'")->fetchAll(PDO::FETCH_COLUMN));
vpn_alert_roles_prefetch($ids);
$pre = [];
foreach ($ids as $id) { $pre[$id] = vpn_alert_roles($id); }
$withConfig = (int)db()->query('SELECT COUNT(*) FROM vpn_config_cache WHERE firewall_id IN (' . implode(',', $ids) . ')')->fetchColumn();
$diff = 0;
$roles = [];
foreach ($ids as $id) {
    $one = vpn_alert_roles($id, true);
    if ($one !== $pre[$id]) { $diff++; }
    foreach ($one as $r) { $roles[$r] = true; }
}
T::ok($withConfig > count($ids) / 2 && count($roles) >= 2, "most firewalls have a cached configuration ({$withConfig} of " . count($ids) . ') and roles differ (' . implode(', ', array_keys($roles)) . ')');
T::eq(0, $diff, 'the prefetched roles equal the per-device ones for all ' . count($ids) . ' firewalls');

// --- VPN topology at scale (vpn.topology_scale) -------------------------------------------------------------------
T::group('VPN topology at scale');
foreach ([100, 300] as $n) {
    $v = $counts[$n]['vpn'];
    T::ok($v['devices'] === $n && $v['tunnels'] >= 2 * $n, "{$n} firewalls: the topology covers the seeded fleet ({$v['tunnels']} tunnels)");
    T::ok($v['same_topology'] && $v['same_findings'], "{$n} firewalls: topology and findings are byte-identical to the old pairwise code");
    T::ok($v['scored'] <= PF_VPN_SCORED_PER_EP_MAX * $v['endpoints'] && $v['probes'] <= PF_VPN_PROBES_PER_EP_MAX * $v['endpoints'],
          sprintf('%d firewalls: matching work is linear (%d pairs scored, %d index lookups for %d endpoints; at most %d and %d per endpoint)',
                  $n, $v['scored'], $v['probes'], $v['endpoints'], PF_VPN_SCORED_PER_EP_MAX, PF_VPN_PROBES_PER_EP_MAX));
}
T::ok($counts[100]['vpn']['probes'] * $counts[300]['vpn']['endpoints'] === $counts[300]['vpn']['probes'] * $counts[100]['vpn']['endpoints']
      && $counts[100]['vpn']['scored'] * $counts[300]['vpn']['endpoints'] === $counts[300]['vpn']['scored'] * $counts[100]['vpn']['endpoints'],
      'the work per endpoint is the same at 100 and at 300 firewalls');
// A fleet of real tunnels (hubs with nine spokes each, WireGuard, IPsec and OpenVPN), at 300 and 1,000 firewalls.
$hsWork = [];
foreach ([300, 1000] as $n) {
    $hs = vfleet_hub_spoke($n);
    $hst = null;
    $topo = vpn_build_topology($hs, [], ['now' => 1800000000], $hst);
    $hsWork[$n] = $hst + ['links' => count(array_filter($topo['tunnels'], fn($x) => $x['b'] !== null))];
    printf("  hub and spoke, %d firewalls: %d tunnels; %d endpoints, %d pairs scored, %d index lookups\n", $n, $hsWork[$n]['links'], $hst['endpoints'], $hst['scored'], $hst['probes']);
}
T::ok($hsWork[300]['links'] === 270 && $hsWork[1000]['links'] === 900, 'hub and spoke: every spoke matched at 300 and at 1,000 firewalls');
T::ok($hsWork[1000]['scored'] <= PF_VPN_SCORED_PER_EP_MAX * $hsWork[1000]['endpoints'] && $hsWork[1000]['probes'] <= PF_VPN_PROBES_PER_EP_MAX * $hsWork[1000]['endpoints']
      && $hsWork[300]['scored'] * $hsWork[1000]['endpoints'] === $hsWork[1000]['scored'] * $hsWork[300]['endpoints'],
      "hub and spoke: pairs scored grow with the fleet, not its square ({$hsWork[300]['scored']} at 300, {$hsWork[1000]['scored']} at 1,000)");
// Customer scope through the page's API at 300 firewalls: a technician gets the firewalls of their customers and no
// other, even though matching ran over the whole fleet.
$apiTech = pf_call('api/vpn_topology.php', ['method' => 'GET', 'session' => pf_session($techId, 'technician')])[0];
$apiAdmin = pf_call('api/vpn_topology.php', ['method' => 'GET', 'session' => $admin])[0];
$techFw = array_map('intval', db()->query('SELECT id FROM firewalls WHERE customer_id IN (' . implode(',', $techCust) . ')')->fetchAll(PDO::FETCH_COLUMN));
sort($techFw);
$seen = array_map('intval', array_column($apiTech['json']['devices'] ?? [], 'id'));
sort($seen);
$tunnelFw = [];
foreach ($apiTech['json']['tunnels'] ?? [] as $x) { foreach ($x['firewall_ids'] ?? [] as $fid) { $tunnelFw[(int)$fid] = true; } }
T::ok(($apiTech['json']['success'] ?? false) && $techFw && $seen === $techFw, 'VPN topology API: a technician sees exactly the ' . count($techFw) . ' firewalls of their customers');
T::ok(!array_diff(array_keys($tunnelFw), $techFw) && !array_filter($outScope, fn($h) => str_contains($apiTech['body'], $h)),
      'and no tunnel or name of the other ' . count($outScope) . ' firewalls');
T::ok(($apiAdmin['json']['success'] ?? false) && count($apiAdmin['json']['devices'] ?? []) === (int)db()->query('SELECT COUNT(*) FROM firewalls')->fetchColumn(),
      'an administrator sees the whole fleet (' . count($apiAdmin['json']['devices'] ?? []) . ' firewalls)');

// --- Indexes (migration 0080) -------------------------------------------------------------------------------------
T::group('Indexes');
$has = fn(string $t, string $i) => (int)db()->query("SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = '{$t}' AND index_name = '{$i}'")->fetchColumn() > 0;
foreach ([['firewall_system_stats', 'idx_recorded_at'], ['firewall_latency', 'idx_measured_at'], ['firewall_gateway_events', 'idx_occurred_at'],
          ['alert_incidents', 'idx_dedupe_source_status']] as [$t, $i]) {
    T::ok($has($t, $i), "{$t}.{$i} exists");
}
foreach ([['firewall_system_stats', 'recorded_at'], ['firewall_latency', 'measured_at']] as [$t, $c]) {
    $plan = db()->query("EXPLAIN SELECT COUNT(*) FROM {$t} WHERE {$c} < DATE_SUB(NOW(), INTERVAL 90 DAY)")->fetch(PDO::FETCH_ASSOC);
    T::ok(($plan['type'] ?? '') === 'range', "the prune query on {$t} reads a range of {$plan['key']}, not the whole table ({$plan['type']})");
}

exit(T::summary());
