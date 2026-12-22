<?php
/**
 * Agit8or Connect, OPNManager as a spoke of the ClientSt0r hub (3.138.0): inbound ticket events through the SDK's
 * Sync::prepare / Sync::apply (receipts, cursors, rollback and retry, conflicts, concurrent workers), ticket
 * correlation (incident, customer, site, firewall, ticket, connection) shown on incidents and firewall details,
 * health and posture fields filled from measured data, per-connection synchronisation timing, connection health,
 * directory links as mapping suggestions, renegotiation on upgrade, and that nothing received acts on a firewall.
 *
 * Real MariaDB transactions on the test database; simulated hub only (signed with the vendored SDK). No real
 * ClientSt0r was contacted.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/connect_hub_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/connect/server.php';
require_once TEST_ROOT . '/inc/connect/directory.php';
require_once TEST_ROOT . '/inc/connect/sync.php';
require_once TEST_ROOT . '/inc/integrations/ticket_view.php';

use Agit8or\Connect\{Bytes, Keys, Webhooks};

if (opnmgr_master_key() === null) {
    putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
}
$tag = '__hub_' . bin2hex(random_bytes(3));
$tables = ['connect_connections', 'connect_keys', 'connect_tenant_grants', 'connect_replay', 'connect_inbound_events', 'connect_subject_revisions',
           'connect_mapping_history', 'connect_directory_links', 'connect_directory_runs', 'connect_sync_state', 'connect_sync_receipt', 'connect_sync_cursor'];
$cleanup = function () use ($tables, $tag) {
    foreach ($tables as $t) {
        db()->exec("DELETE FROM {$t}");
    }
    db()->exec("DELETE FROM integration_destinations WHERE type = 'agit8or_connect'");
    db()->prepare('DELETE FROM alert_incidents WHERE dedupe_key LIKE ?')->execute([$tag . '%']);
    db()->prepare('DELETE FROM firewalls WHERE hostname LIKE ?')->execute([$tag . '%']);
    db()->prepare('DELETE FROM sites WHERE name LIKE ?')->execute([$tag . '%']);
    db()->prepare('DELETE FROM customers WHERE name LIKE ?')->execute([$tag . '%']);
    db()->exec('DROP TRIGGER IF EXISTS test_hub_boom');
    db()->exec("DELETE FROM settings WHERE name LIKE 'connect\\_%'");
    db()->exec("INSERT INTO settings (name, value) VALUES ('connect_enabled','1'),('connect_kill_switch','0'),('connect_public_base_url','https://opnmgr.example.test')");
};
$cleanup();
register_shutdown_function($cleanup);
$req = fn(string $m, string $path, array $headers = [], string $body = '') =>
    connect_dispatch(['method' => $m, 'path' => $path, 'headers' => array_change_key_case($headers, CASE_LOWER), 'body' => $body, 'ip' => '203.0.113.9']);

// --- fixtures: a customer with a site and a firewall, an open incident, an active connection to a hub ----------
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(["{$tag} Acme"]);
$cust = (int)db()->lastInsertId();
db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([$cust, "{$tag} HQ"]);
$site = (int)db()->lastInsertId();
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, last_checkin, customer_id, site_id, cpu_percent, cpu_at)
               VALUES (?, '203.0.113.10', ?, 'online', NOW(), ?, ?, 37.5, NOW())")->execute(["{$tag}-fw", bin2hex(random_bytes(8)), $cust, $site]);
$fw = (int)db()->lastInsertId();
db()->prepare("INSERT INTO alert_incidents (alert_type, severity, status, title, dedupe_key, dedupe_source, customer_id, firewall_id)
               VALUES ('firewall.offline','critical','open','Branch offline',?,?,?,?)")->execute(["{$tag}-1", "{$tag}-1", $cust, $fw]);
$inc = (int)db()->lastInsertId();

$hub = ['installation' => Bytes::uuid4(), 'key' => Keys::generate(), 'peer_conn' => Bytes::uuid4()];
db()->prepare('INSERT INTO connect_connections (uuid, peer_connection_id, role, flow, state, peer_app_type, peer_display_name, peer_app_version, peer_installation_id,
                   peer_origin, peer_discovery_url, peer_endpoints, negotiated_extensions, local_scopes_granted, peer_requested_scopes, scopes_requested, peer_events)
               VALUES (?, ?, "initiator", "code", "active", "clientst0r", "ClientSt0r", "9.2.0", ?, "https://hub.example.test", "https://hub.example.test/.well-known/agit8or-connect",
                       ?, ?, "events:publish", "events:publish", "connection:read events:publish", ?)')
    ->execute([Bytes::uuid4(), $hub['peer_conn'], $hub['installation'], json_encode(['events' => 'https://hub.example.test/connect/v1/events']),
               json_encode(['opnmgr-clientst0r' => 1]), json_encode(array_values(CONNECT_SYNC_KINDS))]);
$connId = (int)db()->lastInsertId();
connect_new_local_key($connId);
connect_store_peer_key($connId, Keys::publicJwk($hub['key']));
connect_ensure_destination($connId, 'tester');
db()->prepare("INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, scopes, granted_by) VALUES (?, 'local', ?, 'org-7', 'events:publish', 'tester')")
    ->execute([$connId, $cust]);
$c = connect_connection($connId);

$ticket = function (string $type, int $rev, string $status, array $extra = []) use ($hub, $inc) {
    $data = array_replace_recursive(['schema' => 'clientst0r.ticket/1', 'incident_id' => "inc-{$inc}", 'revision' => $rev,
        'ticket' => ['number' => 'T-1', 'status' => $status, 'acknowledged' => $status !== 'new', 'created_at' => 1767225620, 'updated_at' => 1767225620 + $rev,
                     'path' => '/tickets/1/']], $extra);
    return Webhooks::envelope($type, 'org-7', $data, $hub['installation'], null, "opnmgr:inc-{$inc}");
};
$send = function (array $env) use ($hub, $c, $req) {
    $body = Webhooks::body($env);
    return $req('POST', '/connect/v1/events', Webhooks::sign($hub['key'], $c['uuid'], $env['id'], $hub['installation'], connect_installation_id(), $body), $body);
};
$stateOf = fn(array $env) => db()->query('SELECT state FROM connect_inbound_events WHERE event_id = ' . db()->quote($env['id']))->fetchColumn();
$commandsBefore = (int)db()->query('SELECT COUNT(*) FROM firewall_commands')->fetchColumn();

// ---------------------------------------------------------------------------------------------------
T::group('Ticket lifecycle through Sync::prepare / Sync::apply');
$e1 = $ticket('clientst0r.ticket.created', 1, 'new');
[$st, , $b] = $send($e1);
T::eq([200, 'accepted', 'processed'], [$st, $b['status'] ?? null, $stateOf($e1)], 'ticket.created accepted and processed');
$link = db()->query("SELECT * FROM integration_ticket_links WHERE incident_id = {$inc}")->fetch(PDO::FETCH_ASSOC);
T::eq([$cust, $site, $fw, 'T-1', 'https://hub.example.test/tickets/1/'], [(int)$link['customer_id'], (int)$link['site_id'], (int)$link['firewall_id'], $link['external_id'], $link['external_url']],
    'correlation kept: customer, site, firewall, ticket and a link on the verified origin');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM connect_sync_receipt WHERE outcome = 'applied'")->fetchColumn(), 'a durable SDK receipt records the event');
T::eq(1, (int)db()->query('SELECT revision FROM connect_sync_cursor')->fetchColumn(), 'and the cursor is at revision 1');
[, , $b] = $send($e1);
T::eq('duplicate', $b['status'] ?? null, 'the same event again is a duplicate');
foreach ([['acknowledged', 2, 'open', null], ['assigned', 3, 'in_progress', null], ['status_changed', 4, 'waiting', null], ['resolved', 6, 'resolved', 'closed'],
          ['reopened', 7, 'open', 'open']] as [$kind, $rev, $status, $want]) {
    $e = $ticket("clientst0r.ticket.{$kind}", $rev, $status, $kind === 'assigned' ? ['ticket' => ['assignee' => 'Sam']] : []);
    $send($e);
    T::eq('processed', $stateOf($e), "ticket.{$kind} processed");
    if ($want !== null) {
        T::eq($want, db()->query("SELECT ticket_state FROM integration_ticket_links WHERE incident_id = {$inc} ORDER BY id DESC LIMIT 1")->fetchColumn(), "ticket state {$want}");
    }
}
$old = $ticket('clientst0r.ticket.status_changed', 5, 'open');
$send($old);
T::eq('ignored', $stateOf($old), 'an out-of-order (older) revision is recorded but not applied');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM connect_sync_receipt WHERE outcome = 'stale'")->fetchColumn(), 'its SDK receipt says stale');
$same = $ticket('clientst0r.ticket.reopened', 7, 'waiting');
$send($same);
T::eq('ignored', $stateOf($same), 'the same revision with different content is not applied');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM connect_sync_receipt WHERE outcome = 'conflict'")->fetchColumn(), 'and is recorded as a conflict for review');
T::eq('open', db()->query("SELECT status FROM alert_incidents WHERE id = {$inc}")->fetchColumn(), 'no ticket event changed the incident\'s own state');
T::eq('online', db()->query("SELECT status FROM firewalls WHERE id = {$fw}")->fetchColumn(), 'nor the firewall');
T::eq($commandsBefore, (int)db()->query('SELECT COUNT(*) FROM firewall_commands')->fetchColumn(), 'and nothing was queued for any firewall');

// ---------------------------------------------------------------------------------------------------
T::group('A failed ticket update rolls back and is applied on retry');
db()->exec("CREATE TRIGGER test_hub_boom BEFORE UPDATE ON integration_ticket_links FOR EACH ROW
            BEGIN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'boom'; END");
$eb = $ticket('clientst0r.ticket.resolved', 8, 'resolved');
$send($eb);
T::eq('failed', $stateOf($eb), 'the event is recorded as failed (the sender was still told it was accepted)');
T::eq(7, (int)db()->query('SELECT revision FROM connect_sync_cursor')->fetchColumn(), 'the cursor did not move');
db()->exec('DROP TRIGGER IF EXISTS test_hub_boom');
$rowId = (int)db()->query('SELECT id FROM connect_inbound_events WHERE event_id = ' . db()->quote($eb['id']))->fetchColumn();
connect_process_inbound_row($rowId);
T::eq('processed', $stateOf($eb), 'the retry applies it');
T::eq(8, (int)db()->query('SELECT revision FROM connect_sync_cursor')->fetchColumn(), 'cursor at 8');

// ---------------------------------------------------------------------------------------------------
T::group('Concurrent workers');
$ec = $ticket('clientst0r.ticket.status_changed', 9, 'waiting');
db()->prepare("INSERT INTO connect_inbound_events (connection_id, event_id, event_type, tenant, customer_id, data, subject_key, revision, state)
               VALUES (?, ?, ?, 'org-7', ?, ?, ?, 9, 'received')")
    ->execute([$connId, $ec['id'], $ec['type'], $cust, json_encode($ec['data']), "ticket:inc-{$inc}"]);
$rowC = (int)db()->lastInsertId();
$worker = 'require "' . TEST_ROOT . '/tests/bootstrap.php"; require_once TEST_ROOT . "/inc/bootstrap_agent.php"; require_once TEST_ROOT . "/inc/connect/server.php";'
        . ' try { connect_process_inbound_row(' . $rowC . '); echo "ok"; } catch (Throwable $e) { echo "err"; }';
$procs = [];
for ($i = 0; $i < 4; $i++) {
    $procs[] = proc_open([PHP_BINARY, '-r', $worker], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes[$i], TEST_ROOT, ['DB_NAME' => getenv('DB_NAME'), 'PATH' => getenv('PATH'),
        'OPNMGR_MASTER_KEY' => getenv('OPNMGR_MASTER_KEY')]);
}
foreach ($procs as $i => $p) {
    stream_get_contents($pipes[$i][1]);
    proc_close($p);
}
T::eq('processed', db()->query("SELECT state FROM connect_inbound_events WHERE id = {$rowC}")->fetchColumn(), 'four workers on one event: processed');
T::eq(1, (int)db()->query("SELECT attempts FROM connect_inbound_events WHERE id = {$rowC}")->fetchColumn(), 'exactly once');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM integration_ticket_links WHERE incident_id = {$inc}")->fetchColumn(), 'one ticket link, never two');

// ---------------------------------------------------------------------------------------------------
T::group('Upgrade: revisions recorded before 3.138.0 still order events');
db()->prepare('INSERT INTO connect_subject_revisions (connection_id, subject_key, revision) VALUES (?, ?, 50) ON DUPLICATE KEY UPDATE revision = 50')
    ->execute([$connId, "ticket:inc-{$inc}"]);
$eu = $ticket('clientst0r.ticket.status_changed', 20, 'open');
$send($eu);
T::eq('ignored', $stateOf($eu), 'an event older than the pre-upgrade cursor is not applied');

// ---------------------------------------------------------------------------------------------------
T::group('Linked tickets shown beside the incident and the firewall');
$html = ticket_links_incident_html($inc);
T::ok(str_contains($html, 'href="https://hub.example.test/tickets/1/"') && str_contains($html, 'never resolves this incident'), 'incident: ticket link and the workflow-only note');
T::ok(str_contains(ticket_links_firewall_card_html($fw), 'Linked tickets'), 'firewall: a Linked tickets card for its open incidents');
db()->prepare('UPDATE integration_ticket_links SET external_url = ? WHERE incident_id = ?')->execute(['javascript:alert(1)', $inc]);
T::ok(!str_contains(ticket_links_incident_html($inc), 'javascript:'), 'a non-https link is shown as text only');
db()->prepare('UPDATE integration_ticket_links SET external_url = ? WHERE incident_id = ?')->execute(['https://hub.example.test/tickets/1/', $inc]);

// ---------------------------------------------------------------------------------------------------
T::group('Health and posture from measured data, within the published schemas');
$h = connect_sync_health($fw);
T::eq(37.5, $h['cpu_pct'], 'CPU from the latest fresh reading');
T::eq([], connect_catalog()->validateEventData(CONNECT_PROFILE, 'opnmgr.firewall.health', $h), 'health matches opnmgr.firewall.health/1');
db()->prepare('UPDATE firewalls SET cpu_at = NOW() - INTERVAL 1 HOUR WHERE id = ?')->execute([$fw]);
T::eq(null, connect_sync_health($fw)['cpu_pct'], 'an old CPU reading is sent as unknown');
db()->prepare("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings) VALUES (?, 64, 'High', 90, 'high', ?)")
    ->execute([$fw, json_encode(['findings' => [['key' => 'mgmt_exposed']], 'unknown' => [], 'accepted' => []])]);
$p = connect_sync_posture($fw);
T::eq([64, 'exposed'], [$p['risk_score'], $p['controls']['management_exposure']], 'risk score and management exposure from a fresh assessment');
T::eq(null, $p['controls']['ip_reputation_inbound'], 'protections not proven active stay unknown');
T::eq([], connect_catalog()->validateEventData(CONNECT_PROFILE, 'opnmgr.security.posture', $p), 'posture matches opnmgr.security.posture/1');
db()->prepare("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings) VALUES (?, 10, 'Low', 90, 'high', ?)")
    ->execute([$fw, json_encode(['findings' => [], 'unknown' => [], 'accepted' => []])]);
T::eq('restricted', connect_sync_posture($fw)['controls']['management_exposure'], 'assessed and clear: restricted');
db()->prepare("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings) VALUES (?, 30, 'Guarded', 40, 'low', ?)")
    ->execute([$fw, json_encode(['findings' => [], 'unknown' => [], 'accepted' => []])]);
$p = connect_sync_posture($fw);
T::eq([null, null], [$p['risk_score'], $p['controls']['management_exposure']], 'a low-confidence assessment is not sent');
$inv = connect_sync_inventory($fw, true);
T::eq([], connect_catalog()->validateEventData(CONNECT_PROFILE, 'opnmgr.firewall.inventory', $inv), 'inventory matches opnmgr.firewall.inventory/1');
T::eq(['site-' . $site, "{$tag} HQ"], [$inv['site']['id'] ?? null, $inv['site']['name'] ?? null], 'the firewall\'s site is referenced by stable id');
$all = json_encode([$inv, connect_sync_health($fw), connect_sync_posture($fw)]);
T::ok(!preg_match('/password|secret|private_key|psk|BEGIN /i', $all), 'no secret-looking material in any synchronised state');

// ---------------------------------------------------------------------------------------------------
T::group('Per-connection timing and coalescing');
db()->prepare("INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, scopes, granted_by) VALUES (?, 'peer', ?, ?, 'events:publish', 'tester')")
    ->execute([$connId, $cust, connect_tenant_id($cust)]);
connect_update($connId, ['sync_health' => 1, 'sync_health_seconds' => 3600]);
$sent = [];
$GLOBALS['CONNECT_TEST_TRANSPORT'] = function ($m, $url, $hdr, $body) use (&$sent) {
    $sent[] = json_decode((string)$body, true)['type'] ?? null;
    return ['status' => 200, 'body' => '{"status":"accepted"}', 'headers' => []];
};
db()->prepare('UPDATE firewalls SET cpu_percent = 10, cpu_at = NOW() WHERE id = ?')->execute([$fw]);
connect_sync_run($connId);
db()->prepare('UPDATE firewalls SET cpu_percent = 90 WHERE id = ?')->execute([$fw]);
connect_sync_run($connId);
T::eq(1, count(array_filter($sent, fn($t) => $t === 'opnmgr.firewall.health')), 'a CPU change within the connection\'s hour is coalesced');
db()->prepare("UPDATE firewalls SET last_checkin = NOW() - INTERVAL 2 HOUR WHERE id = ?")->execute([$fw]);
connect_sync_run($connId);
T::eq(2, count(array_filter($sent, fn($t) => $t === 'opnmgr.firewall.health')), 'a connectivity change is sent at once');

// ---------------------------------------------------------------------------------------------------
T::group('Connection health, mapping suggestions and renegotiation');
db()->prepare('INSERT INTO connect_directory_links (link_key, connection_id, owner_id, peer_installation_id, remote_id, customer_id, last_label, origin) VALUES (?, ?, ?, ?, "org-77", ?, "x", "link")')
    ->execute([hash('sha256', $tag), $connId, connect_installation_id(), $hub['installation'], $cust]);
$hl = connect_health_summary(connect_connection($connId));
T::eq([1, 1, 1], [$hl['grants'], $hl['links'], $hl['firewalls']], 'health: customer mapping, directory link and a synchronised firewall');
T::ok(in_array('opnmgr-clientst0r/1', $hl['extensions'], true), 'negotiated extensions are listed');
db()->exec("DELETE FROM connect_tenant_grants WHERE connection_id = {$connId}");
$sug = connect_mapping_suggestions($connId, []);
T::eq(['org-77', 'high'], [$sug[$cust]['tenant'] ?? null, $sug[$cust]['confidence'] ?? null], 'a directory link suggests the tenant mapping (confirmed by an administrator)');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM connect_tenant_grants WHERE connection_id = {$connId}")->fetchColumn(), 'a suggestion grants nothing');
T::ok(connect_directory_renegotiate(connect_connection($connId), ['extensions' => ['customer-directory' => 1]]), 'Test connection adopts customer-directory/1 from verified discovery');
T::eq(1, connect_directory_extensions(connect_connection($connId))['customer-directory'] ?? null, 'and it is retained on the connection');
T::ok(!connect_directory_renegotiate(connect_connection($connId), ['extensions' => []]), 'never dropped or re-adopted by a later discovery');

// ---------------------------------------------------------------------------------------------------
T::group('Pages');
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "JBSWY3DPEHPK3PXP")')->execute([$tag . 'u']);
$uid = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uid]));
$sess = ['user_id' => $uid, 'username' => 'u', 'role' => 'admin', 'session_version' => 0, 'twofa_verified' => true, 'login_time' => time(),
         'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('d', 64)];
$bad = fn(array $r) => $r['status'] !== 200 || preg_match('/(Warning|Fatal error|Notice|Deprecated): /', $r['body']);
$r = call_endpoint('incidents.php', ['method' => 'GET', 'get' => ['incident' => $inc], 'session' => $sess]);
T::ok(!$bad($r) && str_contains($r['body'], 'Linked tickets') && str_contains($r['body'], 'https://hub.example.test/tickets/1/'), 'incident detail shows the linked ticket');
$r = call_endpoint('connected_applications.php', ['method' => 'GET', 'session' => $sess]);
T::ok(!$bad($r) && str_contains($r['body'], 'Customer mappings:') && str_contains($r['body'], 'Peer certificate:') && str_contains($r['body'], '>Disconnect<')
    && str_contains($r['body'], '>Pause<') && str_contains($r['body'], 'Customer sync'), 'Connected Applications shows connection health and every action');
$r = call_endpoint('firewall_details.php', ['method' => 'GET', 'get' => ['id' => $fw], 'session' => $sess]);
T::ok(!$bad($r) && str_contains($r['body'], 'fd-tickets-h'), 'firewall details shows the Linked tickets card');

$r = call_endpoint('customers.php', ['method' => 'GET', 'session' => $sess]);
T::ok(!$bad($r) && str_contains($r['body'], 'Linked: ClientSt0r'), 'the customers page marks customers linked to the hub');
$r = call_endpoint('connect_directory.php', ['method' => 'GET', 'get' => ['id' => $connId, 'step' => 'ongoing'], 'session' => $sess]);
T::ok(!$bad($r) && str_contains($r['body'], 'Import history'), 'the Ongoing step shows import history');

exit(T::summary());
