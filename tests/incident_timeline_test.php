<?php
/**
 * Incident timeline (incident_timeline.php, inc/incident_timeline.php): UTC normalisation with the stored time and a
 * clock-uncertainty field, upstream outage grouping for ONE customer with downstream symptoms, non-suppression of
 * unrelated incidents, manager telemetry gap labelling, confirmed versus correlated causes, the configuration diff
 * between last healthy and first degraded, technician attribution only from audit actors, customer scope and the page.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/incident_timeline_test.php
 *
 * Fixture (synthetic, documentation addresses): customer A has four sites. Three share the provider "ExampleNet" and
 * lose their gateway within two minutes (one provider outage). The fourth (HQ, another provider) has two VPN tunnels
 * fail at the same time: one to an affected branch (a downstream symptom) and one to an unrelated far end (an
 * unrelated failure that must stay on its own). Customer B has a firewall on the same provider failing at the same
 * moment (never grouped with A). Every firewall stops reporting for 20 minutes earlier on (a manager telemetry gap),
 * and branch 1 alone stops reporting during the outage (a gap of that firewall).
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/incident_timeline.php';

$T = api_fx_tag();
$like = str_replace('_', '\\_', $T) . '%';
$TMP = api_fx_tmpdir('itl');
$fwSub = "SELECT id FROM firewalls WHERE hostname LIKE ?";
api_fx_on_cleanup("DELETE FROM alert_incident_events WHERE incident_id IN (SELECT id FROM alert_incidents WHERE firewall_id IN ({$fwSub}))", [$like]);
foreach (['alert_incidents', 'firewall_system_stats', 'firewall_vpn_events', 'firewall_vpn_tunnels', 'firewall_gateway_events', 'policy_deployment_targets', 'audit_log', 'firewall_certificates'] as $tb) {
    api_fx_on_cleanup("DELETE FROM {$tb} WHERE firewall_id IN ({$fwSub})", [$like]);
}
api_fx_on_cleanup('DELETE FROM sites WHERE name LIKE ?', [$like]);

$admin = api_fx_user('admin');
$_SESSION = ['user_id' => $admin['user_id'], 'username' => $admin['username'], 'role' => 'admin'];

$cA = api_fx_customer('A');
$cB = api_fx_customer('B');
$site = function (int $c, string $n): int {
    db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([$c, api_fx_tag() . "_{$n}"]);
    return (int)db()->lastInsertId();
};
$now = time();
$T0 = $now - 3 * 86400 - 600;     // an hour of the past no other suite writes heartbeats into
$mk = fn(string $label, int $cust, int $site, string $provider, string $wan, string $gw)
    => api_fx_firewall($label, $cust, ['site_id' => $site, 'upstream_provider' => $provider, 'wan_ip' => $wan, 'wan_gateway' => $gw,
                                       'checkin_interval' => 120, 'agent_clock_skew_seconds' => 4]);
$a1 = $mk('a1', $cA, $site($cA, 'branch1'), 'ExampleNet', '198.51.100.11', '198.51.100.1');
$a2 = $mk('a2', $cA, $site($cA, 'branch2'), 'ExampleNet', '198.51.100.12', '198.51.100.1');
$a3 = $mk('a3', $cA, $site($cA, 'branch3'), 'examplenet ', '198.51.100.13', '198.51.100.1');
$hq = $mk('hq', $cA, $site($cA, 'hq'), 'OtherISP', '203.0.113.40', '203.0.113.1');
$b1 = $mk('b1', $cB, $site($cB, 'bsite'), 'ExampleNet', '198.51.100.21', '198.51.100.1');

$dt = fn(int $ts) => date('Y-m-d H:i:s', $ts);
$incident = function (array $fw, string $type, int $fs, string $title, ?string $object = null, ?int $rs = null) use ($dt): int {
    $c = db()->prepare('SELECT customer_id, site_id FROM firewalls WHERE id = ?');
    $c->execute([$fw['id']]);
    $r = $c->fetch(PDO::FETCH_ASSOC);
    db()->prepare('INSERT INTO alert_incidents (dedupe_key, dedupe_source, alert_type, object_key, severity, status, firewall_id, customer_id, site_id, title,
                                                first_seen_at, last_seen_at, resolved_at, notify_count, suppressed)
                   VALUES (?, ?, ?, ?, "critical", ?, ?, ?, ?, ?, ?, ?, ?, 1, 0)')
        ->execute([$rs ? null : bin2hex(random_bytes(8)), 'test', $type, $object, $rs ? 'resolved' : 'open', $fw['id'], $r['customer_id'], $r['site_id'],
                   $title, $dt($fs), $dt($rs ?? $fs + 600), $rs ? $dt($rs) : null]);
    $id = (int)db()->lastInsertId();
    db()->prepare('INSERT INTO alert_incident_events (incident_id, event, detail, occurred_at) VALUES (?, "opened", ?, ?)')->execute([$id, $title, $dt($fs)]);
    if ($rs) {
        db()->prepare('INSERT INTO alert_incident_events (incident_id, event, detail, occurred_at) VALUES (?, "resolved", "condition cleared", ?)')->execute([$id, $dt($rs)]);
    }
    return $id;
};

// Heartbeats every two minutes from T0-3h to T0+3h for every fixture firewall, except a fleet-wide silence from
// T0-90m to T0-70m (the manager was not receiving) and branch 1 alone from T0 to T0+30m.
$hb = db()->prepare('INSERT INTO firewall_system_stats (firewall_id, recorded_at) VALUES (?, ?)');
foreach ([$a1, $a2, $a3, $hq, $b1] as $fw) {
    for ($t = $T0 - 3 * 3600; $t <= $T0 + 3 * 3600; $t += 120) {
        if ($t > $T0 - 5400 && $t < $T0 - 4200) { continue; }
        if ($fw['id'] === $a1['id'] && $t > $T0 && $t < $T0 + 1800) { continue; }
        $hb->execute([$fw['id'], $dt($t)]);
    }
}

// The provider outage (three sites), HQ's two tunnel failures, customer B on the same provider.
db()->prepare('INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, endpoint, status) VALUES (?, "wireguard", "to-branch1", "198.51.100.11:51820", "down")')->execute([$hq['id']]);
db()->prepare('INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, endpoint, status) VALUES (?, "wireguard", "to-partner", "192.0.2.77:51820", "down")')->execute([$hq['id']]);
$iA1 = $incident($a1, 'gateway.down', $T0, 'Gateway WAN_GW down', 'WAN_GW', $T0 + 1800);
$iA2 = $incident($a2, 'gateway.down', $T0 + 60, 'Gateway WAN_GW down', 'WAN_GW', $T0 + 1700);
$iA3 = $incident($a3, 'gateway.down', $T0 + 120, 'Gateway WAN_GW down', 'WAN_GW', $T0 + 1750);
$iA3svc = $incident($a3, 'service.stopped', $T0 + 300, 'Service unbound stopped', 'unbound', $T0 + 1800);
$iHQdown = $incident($hq, 'vpn.down', $T0 + 90, 'VPN tunnel to-branch1 down', 'to-branch1', $T0 + 1850);
$iHQother = $incident($hq, 'vpn.down', $T0 + 30, 'VPN tunnel to-partner down', 'to-partner', $T0 + 2400);
$iB1 = $incident($b1, 'gateway.down', $T0 + 10, 'Gateway WAN_GW down', 'WAN_GW', $T0 + 1800);
$before = db()->query("SELECT id, suppressed, notify_count, status FROM alert_incidents WHERE id IN ({$iA1},{$iA2},{$iA3},{$iA3svc},{$iHQdown},{$iHQother},{$iB1}) ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);

// Gateway and VPN telemetry, a certificate, a probe-free firewall.
db()->prepare('INSERT INTO firewall_gateway_events (firewall_id, gateway_name, from_status, to_status, occurred_at) VALUES (?, "WAN_GW", "none", "down", ?), (?, "WAN_GW", "down", "none", ?)')
    ->execute([$a2['id'], $dt($T0 + 50), $a2['id'], $dt($T0 + 1690)]);
db()->prepare('INSERT INTO firewall_vpn_events (firewall_id, vpn_type, name, from_status, to_status, occurred_at) VALUES (?, "wireguard", "to-partner", "up", "down", ?)')
    ->execute([$hq['id'], $dt($T0 + 25)]);
db()->prepare('INSERT INTO firewall_certificates (firewall_id, refid, name, not_after) VALUES (?, "c1", "webgui", ?)')->execute([$a2['id'], $dt($T0 + 900)]);

// Configuration: branch 2 had a deployment applied 190 s before its gateway went down (inside the 900 s window); branch
// 3 had one two hours earlier (outside it). Branch 2's next backup, received just after the degradation began, also
// carries a rule nobody made through OPNManager.
$xml = fn(string $host, string $extra = '') => "<?xml version=\"1.0\"?>\n<opnsense><system><hostname>{$host}</hostname><domain>example.com</domain></system>"
    . "<interfaces><wan><if>vtnet0</if></wan></interfaces><filter><rule><descr>allow lan</descr><interface>lan</interface></rule>{$extra}</filter></opnsense>";
$backup = function (array $fw, string $content, int $at) use ($TMP, $dt): int {
    $p = $TMP . '/b' . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($p, $content);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, backup_type, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?, ?, "automated", ?, ?, 1, ?, ?)')->execute([$fw['id'], basename($p), $p, hash('sha256', $content), $dt($at), $dt($at)]);
    return (int)db()->lastInsertId();
};
$b2a = $backup($a2, $xml('a2'), $T0 - 3600);
$b2b = $backup($a2, $xml('a2', '<rule><descr>block wan probe</descr><interface>wan</interface></rule>'), $T0 + 100);
$backup($a3, $xml('a3'), $T0 - 9000);
db()->prepare('INSERT INTO policy_deployment_targets (deployment_id, firewall_id, status, applied_at, recovery_deadline, finished_at)
               VALUES (990001, ?, "succeeded", ?, ?, ?), (990002, ?, "succeeded", ?, ?, ?)')
    ->execute([$a2['id'], $dt($T0 - 140), $dt($T0 + 760), $dt($T0 + 800), $a3['id'], $dt($T0 - 7200), $dt($T0 - 6300), $dt($T0 - 6200)]);
$tA2 = (int)db()->query("SELECT id FROM policy_deployment_targets WHERE deployment_id = 990001")->fetchColumn();
db()->prepare("INSERT INTO audit_log (occurred_at, actor_type, username, action, object_type, object_id, firewall_id, message) VALUES
               (?, 'user', ?, 'policy.target.apply', 'policy_target', ?, ?, 'Template apply dispatched')")
    ->execute([$dt($T0 - 140), "{$T}_tech_alice", (string)$tA2, $a2['id']]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Grouping: one provider outage of one customer, downstream symptoms, nothing unrelated swallowed');
$rowsA = itl_customer_incidents($cA, $T0 - 3600, $T0 + 3600);
$groups = itl_group_incidents($rowsA);
$up = array_values(array_filter($groups, fn($g) => $g['kind'] === 'upstream'));
T::eq(1, count($up), 'exactly one upstream group for customer A');
$roles = [];
foreach ($up[0]['members'] ?? [] as $m) { $roles[$m['id']] = $m['role']; }
T::ok(($roles[$iA1] ?? '') === 'upstream' && ($roles[$iA2] ?? '') === 'upstream' && ($roles[$iA3] ?? '') === 'upstream',
    'the three branch gateway failures are the upstream part (provider label compared case- and space-insensitively)');
T::eq(3, $up[0]['sites'] ?? 0, 'the group spans three sites');
T::eq('downstream', $roles[$iA3svc] ?? '', 'a service failure on an affected firewall is a downstream symptom');
T::eq('downstream', $roles[$iHQdown] ?? '', "HQ's tunnel to an affected branch is a downstream symptom");
T::ok(!isset($roles[$iHQother]), "HQ's tunnel to an unrelated far end is NOT in the outage group");
$own = array_values(array_filter($groups, fn($g) => $g['kind'] === 'single' && $g['members'][0]['id'] === $iHQother));
T::eq(1, count($own), 'the unrelated VPN failure is its own group');
$all = [];
foreach ($groups as $g) { foreach ($g['members'] as $m) { $all[] = $m['id']; } }
sort($all);
T::eq(count($rowsA), count($all), 'every incident of the customer appears exactly once');
T::eq(count($all), count(array_unique($all)), 'no incident appears twice');
T::ok(!in_array($iB1, $all, true), "customer B's failure on the same provider is not considered for customer A");
$rowsB = itl_customer_incidents($cB, $T0 - 3600, $T0 + 3600);
T::ok(count($rowsB) === 1 && (itl_group_incidents($rowsB)[0]['kind'] ?? '') === 'single', "customer B's single site is not an upstream group");
$after = db()->query("SELECT id, suppressed, notify_count, status FROM alert_incidents WHERE id IN ({$iA1},{$iA2},{$iA3},{$iA3svc},{$iHQdown},{$iHQother},{$iB1}) ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
T::eq($before, $after, 'grouping suppressed, resolved or re-notified nothing');
$solo = itl_group_incidents([$rowsA[0]]);
T::eq('single', $solo[0]['kind'], 'a single site on its own is never an upstream outage');

T::group('Timeline: UTC, stored time and clock uncertainty');
$tl = itl_build($iA2, 3);
T::ok($tl !== null && count($tl['events']) > 5, 'the timeline builds for branch 2 (' . count($tl['events'] ?? []) . ' entries)');
$ok = true;
foreach ($tl['events'] as $e) {
    $ok = $ok && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $e['at_utc']) && gmdate('Y-m-d\TH:i:s\Z', $e['ts']) === $e['at_utc']
        && $e['source_time'] !== '' && isset($e['clock_uncertainty_s']) && $e['source_tz'] === date_default_timezone_get();
}
T::ok($ok, 'every entry has at_utc (UTC, Z), the stored source time, its zone and a clock uncertainty');
$sorted = array_map(fn($e) => $e['ts'], $tl['events']);
$copy = $sorted; sort($copy);
T::eq($copy, $sorted, 'entries are in chronological order');
$gw = array_values(array_filter($tl['events'], fn($e) => $e['kind'] === 'gateway'));
T::ok($gw && $gw[0]['at_utc'] === gmdate('Y-m-d\TH:i:s\Z', $T0 + 50) && $gw[0]['source_time'] === $dt($T0 + 50)
    && $gw[0]['clock_uncertainty_s'] === 120 && $gw[0]['source_clock'] === 'manager receive',
    'a gateway change keeps its stored manager time, is converted to UTC, and is uncertain by one check-in interval');
$aud = array_values(array_filter($tl['events'], fn($e) => $e['kind'] === 'audit'));
T::ok($aud && $aud[0]['clock_uncertainty_s'] === 0 && $aud[0]['source_clock'] === 'manager', 'a manager action is exact to the manager clock');
$cert = array_values(array_filter($tl['events'], fn($e) => $e['kind'] === 'certificate'));
T::ok($cert && $cert[0]['source_clock'] === 'certificate' && $cert[0]['clock_uncertainty_s'] === 0, 'certificate expiry is on the timeline at its own time');
T::eq(4, $tl['clock']['firewall_skew_s'] !== null ? (int)$tl['clock']['firewall_skew_s'] : null, 'the firewall clock offset is shown');
$cfg = array_values(array_filter($tl['events'], fn($e) => $e['kind'] === 'config'));
T::ok(count($cfg) === 2 && !$cfg[0]['changed'] && $cfg[1]['changed'], 'configuration revisions inside the window are listed, the changed one marked');

T::group('Cause: confirmed only with a direct link; actor only from the audit log');
$conf = array_values(array_filter($tl['causes'], fn($c) => $c['level'] === 'confirmed'));
T::ok(count($conf) === 1 && str_contains($conf[0]['title'], '#990001'), 'branch 2: the deployment applied 140 s before inside its window is the confirmed cause');
T::eq("{$T}_tech_alice", $conf[0]['actor'] ?? null, 'the technician is the audit actor of the apply');
T::eq(gmdate('Y-m-d\TH:i:s\Z', $T0 + 50), $tl['degraded']['at_utc'], 'first observed degraded = the earlier gateway-down telemetry, not the incident open');
T::ok($tl['healthy'] !== null && $tl['healthy']['ts'] < $T0 + 50 && $tl['healthy']['ts'] >= $T0 - 120, 'last known healthy is the last heartbeat before it');
$d = $tl['config_diff'];
T::ok($d['from_backup'] === $b2a && $d['to_backup'] === $b2b && count($d['entries']) === 1 && $d['entries'][0]['change'] === 'added',
    'the configuration diff between healthy and degraded comes from the existing diff tooling (one rule added)');
$corrCfg = array_values(array_filter($tl['causes'], fn($c) => $c['level'] === 'correlated' && str_contains($c['title'], 'configuration difference')));
T::ok($corrCfg && $corrCfg[0]['actor'] === null, 'a configuration difference is correlated and attributed to nobody');
$tl3 = itl_build($iA3, 3);
T::ok(!array_filter($tl3['causes'], fn($c) => $c['level'] === 'confirmed') && array_filter($tl3['causes'], fn($c) => str_contains($c['title'], '#990002')),
    'branch 3: a deployment two hours earlier (outside its window) is only correlated');
T::ok(($tl['group']['kind'] ?? '') === 'upstream' && count($tl['group']['rows']) === 5, "branch 2's timeline shows the outage group with its five members");

T::group('Monitoring gaps: manager telemetry gap versus a firewall gap');
$tl1 = itl_build($iA1, 3);
$gaps = array_values(array_filter($tl1['events'], fn($e) => $e['kind'] === 'gap'));
$mgr = array_values(array_filter($gaps, fn($e) => $e['gap_origin'] === 'manager'));
$fwg = array_values(array_filter($gaps, fn($e) => $e['gap_origin'] === 'firewall'));
T::ok(count($mgr) === 1 && str_contains($mgr[0]['title'], 'Manager telemetry gap') && $mgr[0]['state'] === null,
    'the fleet-wide silence is labelled a manager telemetry gap and is not a degraded state');
T::ok($mgr && abs($mgr[0]['ts'] - ($T0 - 5400)) <= 120, 'it is placed where the silence began');
T::ok(count($fwg) === 1 && str_contains($fwg[0]['title'], 'this firewall did not report') && $fwg[0]['state'] === 'degraded', "branch 1's own silence is a firewall monitoring gap");
T::ok($tl1['gaps']['trusted'], 'enough reporting firewalls to tell the two apart');

T::group('Scope and the page');
$tech = api_fx_user('technician');
scope_set_customers($tech['user_id'], [$cB]);
$r = api_req('incident_timeline.php', $tech, ['method' => 'GET', 'get' => ['incident' => $iA2]]);
T::ok($r['status'] === 404 && !str_contains($r['body'], 'Gateway WAN_GW') && !str_contains($r['body'], 'tech_alice'), "a technician scoped to customer B gets 404 for customer A's incident");
$r = api_req('incident_timeline.php', $tech, ['method' => 'GET', 'get' => ['incident' => $iB1]]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Incident timeline') && !str_contains($r['body'], 'Upstream outage'), 'their own customer\'s incident renders, with no group from another customer');
$ro = api_fx_user('readonly');
$r = api_req('incident_timeline.php', $ro, ['method' => 'GET', 'get' => ['incident' => $iA2]]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Upstream outage') && str_contains($r['body'], 'confirmed'),
    'a read-only user sees the timeline, the group and the confirmed cause');
T::ok(!preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $r['body']), 'no PHP warnings on the page');
$r1 = api_req('incident_timeline.php', $ro, ['method' => 'GET', 'get' => ['incident' => $iA1]]);
T::ok($r1['status'] === 200 && str_contains($r1['body'], 'Manager telemetry gap'), "branch 1's page labels the manager telemetry gap");
$j = api_req('incident_timeline.php', $ro, ['method' => 'GET', 'get' => ['incident' => $iA2, 'hours' => 3, 'format' => 'json']]);
$doc = json_decode($j['body'], true);
T::ok(is_array($doc) && isset($doc['events'][0]['at_utc'], $doc['events'][0]['clock_uncertainty_s']) && !isset($doc['gaps']['beats']), 'JSON export carries the normalised events without raw heartbeats');
$r = api_req('incident_timeline.php', null, ['method' => 'GET', 'get' => ['incident' => $iA2]]);
T::ok($r['status'] !== 200 || !str_contains($r['body'], 'Gateway WAN_GW'), 'anonymous: no timeline');
$inc = (string)file_get_contents(TEST_ROOT . '/incidents.php');
T::ok(str_contains($inc, '/incident_timeline.php?incident='), 'the incident page links to its timeline');
T::ok(!preg_match('/\b(INSERT|UPDATE|DELETE)\b/i', (string)file_get_contents(TEST_ROOT . '/inc/incident_timeline.php')), 'the timeline library never writes');

exit(T::summary());
