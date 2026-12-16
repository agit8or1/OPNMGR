<?php
/**
 * Operations pages: alert incidents (incidents.php), fleet health (firewall_health.php), fleet updates
 * (fleet_updates.php) and AI security reports (ai_reports.php).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pages2_operations_test.php
 *
 * Every page is rendered through tests/runner.php as a real signed-in user. Telemetry rows (gateways, tunnels,
 * services, CARP, certificates, gateway events) are written the way the check-in stores them. Starting an update ring
 * only queues commands in the test database; nothing is sent anywhere. Documentation addresses and example.com only.
 *
 * Regressions pinned here (fixed with this suite):
 *  - set_update_ring() (inc/fleet_updates.php) took MySQL's changed-row count for "found", so choosing the ring a
 *    firewall was already in answered "Firewall not found".
 *  - firewall_health.php's certificate table had lost an `else`: certificates in use showed no days remaining at all
 *    (not even "expired"), while unused ones showed "not in use" next to an expiry badge.
 */

require_once __DIR__ . '/lib/api_fixtures.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

$tag = api_fx_tag();
$get = fn(string $p, ?array $s, array $q = []) => call_endpoint($p, ['method' => 'GET', 'session' => $s, 'get' => $q]);
$post = fn(string $p, ?array $s, array $f, array $q = []) => call_endpoint($p, ['method' => 'POST', 'session' => $s, 'post' => $f, 'get' => $q]);

$admin = api_fx_user('admin');
$tech  = api_fx_user('technician');
$ro    = api_fx_user('readonly');
$custA = api_fx_customer('ops_a');
$custB = api_fx_customer('ops_b');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$tech['user_id'], $custA]);
$fwA = api_fx_firewall('ops-a', $custA, ['wan_ip' => '198.51.100.61', 'lan_ip' => '192.168.61.1', 'agent_version' => '1.9.3']);
$fwB = api_fx_firewall('ops-b', $custB, ['agent_version' => '1.2.0']);

// ---------------------------------------------------------------------------------------------------------------
T::group('incidents.php: list, detail and scope');
api_fx_on_cleanup('DELETE FROM alert_incident_events WHERE incident_id IN (SELECT id FROM alert_incidents WHERE dedupe_source LIKE ?)', [$tag . '%']);
api_fx_on_cleanup('DELETE FROM alert_incidents WHERE dedupe_source LIKE ?', [$tag . '%']);
function ops_incident(string $key, int $fwId, int $custId, array $cols = []): int {
    db()->prepare("INSERT INTO alert_incidents (dedupe_key, dedupe_source, alert_type, severity, status, firewall_id, customer_id, title, detail, metadata,
                   first_seen_at, last_seen_at, occurrence_count, notify_count)
                   VALUES (?, ?, 'firewall.offline', 'critical', 'open', ?, ?, ?, ?, ?, DATE_SUB(NOW(), INTERVAL 2 HOUR), NOW(), 3, 1)")
        ->execute([$key, $key, $fwId, $custId, 'Firewall ' . $key . ' offline', $cols['detail'] ?? null, $cols['metadata'] ?? null]);
    $id = (int)db()->lastInsertId();
    unset($cols['detail'], $cols['metadata']);
    foreach ($cols as $c => $v) {
        db()->prepare("UPDATE alert_incidents SET `{$c}` = ? WHERE id = ?")->execute([$v, $id]);
    }
    return $id;
}
$longDetail = 'The firewall stopped checking in. ' . str_repeat('Lorem ipsum dolor sit amet. ', 6) . 'TAIL-MARKER';
$incA = ops_incident($tag . '-a', $fwA['id'], $custA, ['detail' => $longDetail,
    'metadata' => json_encode(['seconds_since_checkin' => 5400, 'address' => '198.51.100.61', 'checks' => ['ping' => 'fail']])]);
$incHeld = ops_incident($tag . '-held', $fwA['id'], $custA, ['severity' => 'warning', 'suppressed' => 1, 'suppressed_reason' => 'Maintenance window', 'alert_type' => 'gateway.down', 'object_key' => 'WAN_GW']);
$incB = ops_incident($tag . '-b', $fwB['id'], $custB);
$incGone = ops_incident($tag . '-gone', 999999990, $custA, ['severity' => 'info']);
db()->prepare("INSERT INTO alert_incident_events (incident_id, event, detail, actor) VALUES (?, 'opened', 'First seen', 'system'), (?, 'notified', 'Email sent', 'system')")
    ->execute([$incA, $incA]);
$b = $get('incidents.php', $ro)['body'];
T::ok(str_contains($b, 'Firewall ' . $tag . '-a offline') && str_contains($b, 'Firewall ' . $tag . '-b offline'), 'a read-only user sees the open incidents');
T::ok(!str_contains($b, 'TAIL-MARKER') && str_contains($b, '…'), 'a long detail is shortened in the list');
T::ok(str_contains($b, 'title="Maintenance window">held</span>'), 'an incident whose notifications are held says so');
T::ok(!str_contains($b, 'name="acknowledge"'), 'a read-only user is offered no acknowledge button');
$b = $get('incidents.php', $ro, ['severity' => 'warning', 'type' => 'gateway.down'])['body'];
T::ok(str_contains($b, $tag . '-held') && !str_contains($b, 'Firewall ' . $tag . '-a offline'), 'filters by severity and type');
$b = $get('incidents.php', $ro, ['customer' => (string)$custB])['body'];
T::ok(str_contains($b, $tag . '-b') && !str_contains($b, 'Firewall ' . $tag . '-a offline'), 'filters by customer');
$b = $get('incidents.php', $tech)['body'];
T::ok(str_contains($b, $tag . '-a offline') && !str_contains($b, $tag . '-b offline'), "a scoped technician sees only their customer's incidents");

$b = $get('incidents.php', $ro, ['incident' => (string)$incA])['body'];
T::ok(str_contains($b, 'id="incident-detail"') && str_contains($b, 'Incident #' . $incA), 'the detail view opens');
T::ok(str_contains($b, 'TAIL-MARKER'), 'it shows the whole detail');
T::ok(str_contains($b, '<code>198.51.100.61</code>') && str_contains($b, '192.168.61.1'), 'and the WAN and LAN addresses');
T::ok(str_contains($b, '(90 minutes)'), 'seconds since check-in are also given in minutes');
T::ok(str_contains($b, '{&quot;ping&quot;:&quot;fail&quot;}'), 'structured metadata is shown as JSON');
T::ok((bool)preg_match('#Address</th>.*Checks</th>.*Seconds since checkin</th>#s', $b), 'addresses are listed first in the recorded data');
T::ok(str_contains($b, 'still open') && str_contains($b, 'so far'), 'an open incident says it is still open');
T::ok(str_contains($b, '2 hours') || str_contains($b, '2.0 hours'), 'and how long it has been open');
T::ok(str_contains($b, 'Email sent'), 'the timeline is shown');
T::ok(str_contains($b, 'the firewall itself'), 'an incident without an object is about the firewall itself');
$b = $get('incidents.php', $ro, ['incident' => (string)$incHeld])['body'];
T::ok(str_contains($b, '<code>WAN_GW</code>') && str_contains($b, 'notifications held'), 'the detail of a held incident names its object and the hold');
$b = $get('incidents.php', $ro, ['incident' => (string)$incGone])['body'];
T::ok(str_contains($b, 'no longer exists'), 'an incident on a deleted firewall says the firewall no longer exists');
$b = $get('incidents.php', $tech, ['incident' => (string)$incB])['body'];
T::ok(!str_contains($b, 'Incident #' . $incB), "a scoped technician cannot open another customer's incident");

T::group('incidents.php: acknowledging');
$status = fn(int $id) => db()->query("SELECT status FROM alert_incidents WHERE id = {$id}")->fetchColumn();
$b = $post('incidents.php', $tech, ['csrf' => 'stale', 'acknowledge' => 1, 'incident_id' => (string)$incA])['body'];
T::ok(str_contains($b, 'Invalid CSRF token.') && $status($incA) === 'open', 'an acknowledgement without the CSRF token is refused');
$b = $post('incidents.php', $ro, ['csrf' => API_FX_CSRF, 'acknowledge' => 1, 'incident_id' => (string)$incA])['body'];
T::ok(str_contains($b, 'does not permit acknowledging') && $status($incA) === 'open', 'a read-only user cannot acknowledge');
$b = $post('incidents.php', $tech, ['csrf' => API_FX_CSRF, 'acknowledge' => 1, 'incident_id' => (string)$incB])['body'];
T::ok(str_contains($b, 'That incident is not open') && $status($incB) === 'open', "a scoped technician cannot acknowledge another customer's incident");
$b = $post('incidents.php', $tech, ['csrf' => API_FX_CSRF, 'acknowledge' => 1, 'incident_id' => (string)$incA, 'note' => 'Power work on site'])['body'];
T::ok(str_contains($b, 'Incident acknowledged.') && $status($incA) === 'acknowledged', 'a technician acknowledges an incident of their customer');
T::eq('Power work on site', db()->query("SELECT acknowledged_note FROM alert_incidents WHERE id = {$incA}")->fetchColumn(), 'with the note');
$b = $post('incidents.php', $tech, ['csrf' => API_FX_CSRF, 'acknowledge' => 1, 'incident_id' => (string)$incA])['body'];
T::ok(str_contains($b, 'That incident is not open'), 'acknowledging it twice is refused');
$b = $get('incidents.php', $ro, ['incident' => (string)$incA])['body'];
T::ok(str_contains($b, 'Acknowledged</th>') && str_contains($b, 'Power work on site'), 'the detail shows who acknowledged it and why');
T::ok(str_contains($get('incidents.php', $ro)['body'], 'ack ' . htmlspecialchars($tech['username'])), 'and the list shows it acknowledged');

// ---------------------------------------------------------------------------------------------------------------
T::group('firewall_health.php');
foreach (['firewall_gateways', 'firewall_vpn_tunnels', 'firewall_services', 'firewall_certificates', 'firewall_carp', 'firewall_gateway_events'] as $t) {
    api_fx_on_cleanup("DELETE FROM {$t} WHERE firewall_id IN (?, ?)", [$fwA['id'], $fwB['id']]);
}
db()->prepare("INSERT INTO firewall_gateways (firewall_id, name, interface, address, status, latency_ms, loss_percent, is_default) VALUES
               (?, 'WAN_GW', 'igc0', '198.51.100.1', 'online', 4.2, 0, 1), (?, 'BACKUP_GW', 'igc1', '203.0.113.1', 'down', NULL, 100, 0)")
    ->execute([$fwA['id'], $fwA['id']]);
db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, peer, endpoint, status, enabled, latest_handshake, rx_bytes, tx_bytes) VALUES
               (?, 'wireguard', 'wg-office', 'peer1', '203.0.113.50:51820', 'up', 1, DATE_SUB(NOW(), INTERVAL 30 SECOND), 3221225472, 1048576),
               (?, 'ipsec', 'branch-tunnel', '203.0.113.60', '', 'idle', 1, NULL, NULL, NULL)")
    ->execute([$fwA['id'], $fwA['id']]);
db()->prepare("INSERT INTO firewall_services (firewall_id, name, description, running, enabled) VALUES (?, 'unbound', 'DNS resolver', 1, 1), (?, 'ntpd', 'Time', 0, 1)")
    ->execute([$fwA['id'], $fwA['id']]);
db()->prepare("INSERT INTO firewall_carp (firewall_id, vhid, interface, address, state) VALUES (?, 1, 'igc1', '192.168.61.254', 'MASTER'), (?, 2, 'igc2', '', 'BACKUP')")
    ->execute([$fwA['id'], $fwA['id']]);
db()->prepare("INSERT INTO firewall_certificates (firewall_id, refid, name, issuer, not_after, days_remaining, in_use) VALUES
               (?, 'c1', 'web-gui', 'Example CA', DATE_SUB(NOW(), INTERVAL 3 DAY), -3, 1), (?, 'c2', 'spare', 'Example CA', NOW(), 5, 0), (?, 'c3', 'vpn', 'Example CA', NOW(), 200, 1)")
    ->execute([$fwA['id'], $fwA['id'], $fwA['id']]);
$ev = db()->prepare("INSERT INTO firewall_gateway_events (firewall_id, gateway_name, from_status, to_status, occurred_at) VALUES (?, 'BACKUP_GW', ?, ?, DATE_SUB(NOW(), INTERVAL ? MINUTE))");
foreach ([[ 'online', 'down', 50], ['down', 'online', 40], ['online', 'down', 30], ['down', 'online', 20], ['online', 'down', 10]] as [$f, $t2, $m]) {
    $ev->execute([$fwA['id'], $f, $t2, $m]);
}
db()->prepare('UPDATE firewalls SET agent_auth_failures = 4, agent_clock_skew_seconds = 400, last_update_result = "failed", last_update_error = ? WHERE id = ?')
    ->execute(['pkg: repository unreachable ' . str_repeat('x', 80), $fwA['id']]);
$b = $get('firewall_health.php', $ro)['body'];
T::ok(str_contains($b, '<h1') && str_contains($b, htmlspecialchars($fwA['hostname'])), 'a read-only user sees fleet health');
T::ok((bool)preg_match('#' . preg_quote(htmlspecialchars($fwA['hostname']), '#') . ' &middot;\s*BACKUP_GW &mdash;\s*5 transitions in 24h#', $b), 'a flapping gateway is called out with its transitions');
T::ok(str_contains($b, 'expired 3d ago'), 'an expired certificate in use is listed as expired');
T::ok(str_contains($b, '4 failures'), 'agent authentication failures are shown');
T::ok(str_contains($b, '400s</span>'), 'the agent clock skew is shown');
T::ok(str_contains($b, 'pkg: repository unreachable') && !str_contains($b, str_repeat('x', 80)), 'the last update error is shown, shortened');
T::ok(str_contains($b, '1 down</span>') && str_contains($b, '1 stopped</span>'), 'the fleet row counts the down gateway and the stopped service');
$b = $get('firewall_health.php', $ro, ['firewall' => (string)$fwA['id']])['body'];
T::ok(str_contains($b, 'WAN_GW') && (bool)preg_match('#4\.20* ms#', $b) && (bool)preg_match('#100(\.0+)? %#', $b), 'the detail lists gateways with latency and loss');
T::ok(str_contains($b, 'wg-office') && str_contains($b, '3 GB'), 'the detail lists VPN tunnels with traffic');
T::ok(str_contains($b, 'No handshake recently'), 'an idle tunnel is explained, not shown as down');
T::ok(str_contains($b, 'DNS resolver') && (bool)preg_match('#ntpd.*?>\s*stopped\s*<#s', $b), 'the detail lists services and which are stopped');
T::ok(str_contains($b, '192.168.61.254') && str_contains($b, 'MASTER') && str_contains($b, 'BACKUP'), 'the detail lists CARP addresses and states');
T::ok((bool)preg_match('#>spare</td>.*?not in use</span>\s*</td>#s', $b), 'a certificate the firewall does not use is marked so, with no expiry badge');
T::ok((bool)preg_match('#>vpn</td>.*?200 days\s*</span>#s', $b), 'a certificate in use shows its days remaining');
T::ok((bool)preg_match('#>web-gui</td>.*?expired 3d ago\s*</span>#s', $b), 'an expired certificate in use shows how long ago it expired');
$b = $get('firewall_health.php', $ro, ['firewall' => (string)$fwB['id']])['body'];
T::ok(str_contains($b, 'has not reported health telemetry') && str_contains($b, 'currently 1.2.0'), 'a firewall without telemetry names the agent version it needs');
$r = $get('firewall_health.php', $tech, ['firewall' => (string)$fwB['id']]);
T::eq(404, $r['status'], "a scoped technician cannot open another customer's firewall health");
T::ok(!str_contains($get('firewall_health.php', $tech)['body'], htmlspecialchars($fwB['hostname'])), 'and does not see it in the fleet list');

// ---------------------------------------------------------------------------------------------------------------
T::group('fleet_updates.php: rings');
api_fx_on_cleanup('DELETE FROM update_campaign_targets WHERE campaign_id IN (SELECT id FROM update_campaigns WHERE name LIKE ?)', [$tag . '%']);
api_fx_on_cleanup('DELETE FROM update_campaigns WHERE name LIKE ?', [$tag . '%']);
$ring = fn(int $id) => db()->query("SELECT update_ring FROM firewalls WHERE id = {$id}")->fetchColumn();
db()->prepare('UPDATE firewalls SET updates_available = 1, reboot_required = 1, current_version = "24.7.3", available_version = "24.7.9" WHERE id = ?')->execute([$fwA['id']]);
$b = $get('fleet_updates.php', $ro)['body'];
T::ok(str_contains($b, '<h1>Fleet Updates</h1>') && str_contains($b, htmlspecialchars($fwA['hostname'])), 'a read-only user sees fleet updates');
$b = $post('fleet_updates.php', $ro, ['csrf' => API_FX_CSRF, 'set_ring' => 1, 'firewall_id' => (string)$fwA['id'], 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'does not permit changing rings') && $ring($fwA['id']) !== 'canary', 'a read-only user cannot change a ring');
$b = $post('fleet_updates.php', $tech, ['csrf' => 'stale', 'set_ring' => 1, 'firewall_id' => (string)$fwA['id'], 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'Invalid CSRF token.') && $ring($fwA['id']) !== 'canary', 'a ring change without the CSRF token is refused');
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'set_ring' => 1, 'firewall_id' => (string)$fwB['id'], 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'Firewall not found') && $ring($fwB['id']) !== 'canary', "a scoped technician cannot change another customer's ring");
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'set_ring' => 1, 'firewall_id' => (string)$fwA['id'], 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'Ring updated.') && $ring($fwA['id']) === 'canary', 'a technician moves a firewall of their customer to canary');
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'set_ring' => 1, 'firewall_id' => (string)$fwA['id'], 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'Ring updated.') && !str_contains($b, 'Firewall not found'), 'choosing the ring it is already in is not "Firewall not found"');
$b = $post('fleet_updates.php', $admin, ['csrf' => API_FX_CSRF, 'set_ring' => 1, 'firewall_id' => '999999999', 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'Firewall not found'), 'a firewall that does not exist is still not found');
$b = $post('fleet_updates.php', $admin, ['csrf' => API_FX_CSRF, 'set_ring' => 1, 'firewall_id' => (string)$fwA['id'], 'ring' => 'everyone'])['body'];
T::ok(str_contains($b, 'Unknown ring') && $ring($fwA['id']) === 'canary', 'an unknown ring is refused');

T::group('fleet_updates.php: campaigns');
$campaign = function (string $name): ?array {
    $s = db()->prepare('SELECT * FROM update_campaigns WHERE name = ?');
    $s->execute([$name]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
};
$b = $post('fleet_updates.php', $ro, ['csrf' => API_FX_CSRF, 'create_campaign' => 1, 'name' => $tag . ' ro', 'targets' => [$fwA['id']]])['body'];
T::ok(str_contains($b, 'does not permit starting updates') && $campaign($tag . ' ro') === null, 'a read-only user cannot create a campaign');
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'create_campaign' => 1, 'name' => $tag . ' mixed', 'targets' => [$fwA['id'], $fwB['id']]])['body'];
T::ok(str_contains($b, 'Firewall not found') && $campaign($tag . ' mixed') === null, "a campaign including another customer's firewall is refused");
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'create_campaign' => 1, 'name' => '', 'targets' => [$fwA['id']]])['body'];
T::ok(str_contains($b, 'Give the campaign a name'), 'a campaign needs a name');
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'create_campaign' => 1, 'name' => $tag . ' empty', 'targets' => []])['body'];
T::ok(str_contains($b, 'Select at least one firewall'), 'and at least one firewall');
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'create_campaign' => 1, 'name' => $tag . ' January', 'operation' => 'check',
    'description' => 'Monthly', 'targets' => [$fwA['id']]])['body'];
$c = $campaign($tag . ' January');
T::ok(str_contains($b, 'Campaign created.') && $c !== null && $c['status'] === 'draft', 'a technician creates a draft campaign for their firewall');
T::eq('check', $c['operation'] ?? null, 'with the chosen operation');
$cid = (int)($c['id'] ?? 0);
T::eq('canary', db()->query("SELECT ring FROM update_campaign_targets WHERE campaign_id = {$cid}")->fetchColumn(), "the target joins in its firewall's ring");
$b = $get('fleet_updates.php', $tech)['body'];
T::ok(str_contains($b, htmlspecialchars($tag . ' January')) && str_contains($b, '1 pending'), 'the campaign is listed with its pending target');
$b = $post('fleet_updates.php', $ro, ['csrf' => API_FX_CSRF, 'start_ring' => 1, 'campaign_id' => (string)$cid, 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'does not permit starting updates'), 'a read-only user cannot start a ring');
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'start_ring' => 1, 'campaign_id' => (string)$cid, 'ring' => 'pilot'])['body'];
T::ok(str_contains($b, 'No firewalls in the pilot ring'), 'starting a ring with no targets is refused');
$cmds = fn() => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwA['id']}")->fetchColumn();
$before = $cmds();
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'start_ring' => 1, 'campaign_id' => (string)$cid, 'ring' => 'canary'])['body'];
T::ok(str_contains($b, 'Ring started: 1 dispatched'), 'starting the canary ring dispatches its firewall');
T::eq($before + 1, $cmds(), 'one command is queued for it');
T::eq('running', $campaign($tag . ' January')['status'] ?? null, 'and the campaign is running');
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'dispatch' => 1, 'campaign_id' => (string)$cid])['body'];
T::ok(str_contains($b, '0 dispatched'), 'dispatching again queues nothing twice');
T::eq($before + 1, $cmds(), 'no second command is queued');
$s = db()->prepare('INSERT INTO update_campaigns (name, operation, status, created_by_username) VALUES (?, "install", "draft", "x")');
$s->execute([$tag . ' other']);
$otherCid = (int)db()->lastInsertId();
db()->prepare('INSERT INTO update_campaign_targets (campaign_id, firewall_id, ring) VALUES (?, ?, "production")')->execute([$otherCid, $fwB['id']]);
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'dispatch' => 1, 'campaign_id' => (string)$otherCid])['body'];
T::ok(str_contains($b, 'Campaign not found.'), "a scoped technician cannot dispatch another customer's campaign");
$b = $post('fleet_updates.php', $tech, ['csrf' => API_FX_CSRF, 'start_ring' => 1, 'campaign_id' => (string)$otherCid, 'ring' => 'production'])['body'];
T::ok(str_contains($b, 'Campaign not found'), 'nor start its ring');
T::ok(!str_contains($get('fleet_updates.php', $tech)['body'], htmlspecialchars($tag . ' other')), 'nor see it listed');
T::ok(str_contains($get('fleet_updates.php', $admin)['body'], htmlspecialchars($tag . ' other')), 'an administrator sees every campaign');
$b = $get('fleet_updates.php', $ro, ['ring' => 'canary', 'updates_only' => '1'])['body'];
T::ok(str_contains($b, htmlspecialchars($fwA['hostname'])) && !str_contains($b, htmlspecialchars($fwB['hostname'])), 'the fleet list filters by ring and pending updates');

// ---------------------------------------------------------------------------------------------------------------
T::group('ai_reports.php');
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, scan_type, provider, model, overall_grade, security_score, risk_level, summary, concerns,
               recommendations, improvements, created_at) VALUES (?, 'config_with_logs', 'example', 'model-x', 'C', 61, 'high', ?, ?, ?, ?, NOW())")
    ->execute([$fwA['id'], "Line one\nLine two", serialize(['Open SSH on WAN', '', 'Weak <b>cipher</b>']), 'Close port 22', serialize(['Enable IDS'])]);
$repA = (int)db()->lastInsertId();
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, scan_type, provider, model, overall_grade, security_score, risk_level, summary, created_at)
               VALUES (?, 'config_only', 'example', 'model-x', 'A', 95, 'low', 'All fine', NOW())")->execute([$fwB['id']]);
$repB = (int)db()->lastInsertId();
api_fx_on_cleanup('DELETE FROM ai_scan_findings WHERE report_id IN (?, ?)', [$repA, $repB]);
api_fx_on_cleanup('DELETE FROM ai_scan_reports WHERE id IN (?, ?)', [$repA, $repB]);
$fi = db()->prepare('INSERT INTO ai_scan_findings (report_id, source, category, severity, title, description, recommendation, affected_rules) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
$fi->execute([$repA, 'config', 'Exposure', 'critical', 'SSH open to any', "Port 22 accepts\nany source", 'Restrict the source',
    "<rule><interface>wan</interface><destination_port>22</destination_port><descr>Allow SSH</descr></rule>\n- free text rule"]);
$fi->execute([$repA, 'config', '', 'low', 'Unused alias', 'Alias X is unused', '', '']);
$fi->execute([$repA, 'logs', 'Brute force', 'high', 'Repeated SSH failures', 'Failures from 203.0.113.9', 'Block the source', 'N/A']);
$b = $get('ai_reports.php', $ro)['body'];
T::ok(str_contains($b, htmlspecialchars($fwA['hostname'])) && str_contains($b, htmlspecialchars($fwB['hostname'])), 'a read-only user sees every report in scope');
$b = $get('ai_reports.php', $tech)['body'];
T::ok(str_contains($b, 'data-view-report="' . $repA . '"') && !str_contains($b, 'data-view-report="' . $repB . '"'), "a scoped technician sees only their customer's reports");
$b = $get('ai_reports.php', $ro, ['firewall_id' => (string)$fwB['id']])['body'];
T::ok(str_contains($b, 'data-view-report="' . $repB . '"') && !str_contains($b, 'data-view-report="' . $repA . '"') && str_contains($b, 'Clear Filter'), 'reports filter by firewall');
$b = $get('ai_reports.php', $ro, ['report_id' => (string)$repA])['body'];
T::ok(str_contains($b, 'Line one<br />') && str_contains($b, 'Line two'), 'the executive summary keeps its line breaks');
T::ok(str_contains($b, 'Open SSH on WAN') && str_contains($b, '• Weak &lt;b&gt;cipher&lt;/b&gt;'), 'serialized concerns are listed as bullets, escaped');
T::ok(str_contains($b, 'Close port 22') && str_contains($b, 'Enable IDS'), 'recommendations and improvements are shown');
T::ok(str_contains($b, '3 issues detected'), 'all findings are counted');
T::ok(str_contains($b, 'SSH open to any') && str_contains($b, 'Category: Exposure') && str_contains($b, 'Restrict the source'), 'configuration findings are shown with category and fix');
T::ok(str_contains($b, 'interface=wan  destination_port=22  descr=Allow SSH') && str_contains($b, 'free text rule') && !str_contains($b, '&lt;rule&gt;'), 'cited XML rules are summarised to their identifying fields');
T::ok(strpos($b, 'SSH open to any') < strpos($b, 'Unused alias'), 'findings are ordered by severity');
T::ok(str_contains($b, 'Log Analysis') && str_contains($b, 'Repeated SSH failures'), 'log findings are shown in their own section');
$b = $get('ai_reports.php', $tech, ['report_id' => (string)$repB])['body'];
T::ok(!str_contains($b, 'All fine'), "a scoped technician cannot open another customer's report");

exit(T::summary());
