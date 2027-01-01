<?php
/**
 * Agit8or Connect in OPNManager (3.86.0), against a simulated Clientst0r peer built from the same PHP SDK
 * (lib/agit8or-connect). Covers: vendored SDK and catalog integrity, off-by-default endpoints, pairing in both
 * directions with SAS, approvals and customer mapping, tokens with DPoP, Test connection, the native connector
 * (alert mapping, tenant = our id, unmapped customers never sent), inbound ticket events (signature, tenant
 * isolation, duplicates, ordering, ticket state never resolves an incident), suspension, revocation and the kill
 * switch, and credential-free logs.
 *
 * Simulated peer only: no real Clientst0r was contacted. Live interoperability is a separate validation.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/agit8or_connect_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/connect/server.php';
require_once TEST_ROOT . '/inc/connect/pairing.php';
require_once TEST_ROOT . '/inc/connect/quick_connect.php';
require_once TEST_ROOT . '/inc/integrations/connector_agit8or_connect.php';

use Agit8or\Connect\{Bytes, ConnectError, Json, Jws, Keys, MemoryReplayStore, Pairing, Tokens, Webhooks};

/** 'valid' when $fn returns, else the ConnectError code. */
function code_of(callable $fn): string
{
    try {
        $fn();
        return 'valid';
    } catch (ConnectError $e) {
        return $e->errorCode;
    }
}

if (opnmgr_master_key() === null) {
    putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
}

// ---------------------------------------------------------------------------------------------------
T::group('Vendored SDK and catalog integrity');
$pin = json_decode((string)file_get_contents(TEST_ROOT . '/lib/agit8or-connect/PIN.json'), true);
$bad = [];
foreach ($pin['files'] as $rel => $sha) {
    $f = TEST_ROOT . '/lib/agit8or-connect/' . $rel;
    if (!is_file($f) || hash_file('sha256', $f) !== $sha) {
        $bad[] = $rel;
    }
}
T::ok($bad === [], 'every vendored file matches PIN.json' . ($bad ? ': ' . implode(', ', array_slice($bad, 0, 3)) : ''));
T::ok(preg_match('/^[0-9a-f]{40}$/', $pin['commit']) === 1, 'pinned to an upstream commit');
$lock = json_decode((string)file_get_contents(TEST_ROOT . '/.github/connect-sdk-lock.json'), true);
T::eq($pin['commit'], $lock['installed_source_commit'] ?? null, 'the update lock names the vendored source commit');
T::eq(\Agit8or\Connect\Protocol::SDK_VERSION, $lock['installed_version'] ?? null, 'and the vendored SDK version');
$cat = connect_catalog();
T::ok(isset($cat->applications['clientst0r'], $cat->profiles[CONNECT_PROFILE]), 'bundled catalog verifies against the pinned digest');

// ---------------------------------------------------------------------------------------------------
$cleanup = function () {
    foreach (['connect_connections', 'connect_keys', 'connect_tenant_grants', 'connect_replay', 'connect_pairing', 'connect_inbound_events',
              'connect_subject_revisions', 'connect_mapping_history', 'connect_sync_exclusions'] as $t) {
        db()->exec("DELETE FROM {$t}");
    }
    db()->exec("DELETE FROM integration_destinations WHERE type = 'agit8or_connect'");
    db()->exec("DELETE FROM settings WHERE name LIKE 'connect\\_%'");
    db()->exec("INSERT INTO settings (name, value) VALUES ('connect_enabled','0'),('connect_kill_switch','0'),('connect_public_base_url','https://opnmgr.example.test')");
};
$cleanup();
register_shutdown_function($cleanup);
$req = fn(string $m, string $path, array $headers = [], string $body = '') =>
    connect_dispatch(['method' => $m, 'path' => $path, 'headers' => array_change_key_case($headers, CASE_LOWER), 'body' => $body, 'ip' => '203.0.113.9']);

T::group('Off by default');
[$st] = $req('GET', '/.well-known/agit8or-connect');
T::eq(404, $st, 'discovery answers 404 while Connect is off');
[$st] = $req('POST', '/connect/v1/events', [], '{}');
T::eq(404, $st, 'and so does every endpoint');
connect_set_setting('connect_enabled', '1');
[$st, , $doc] = $req('GET', '/.well-known/agit8or-connect');
T::eq(200, $st, 'discovery once enabled');
T::eq('opnmgr', $doc['app']['type'] ?? null, 'app type opnmgr');
T::eq(1, $doc['extensions'][CONNECT_PROFILE_EXTENSION] ?? null, 'advertises the opnmgr-clientst0r/1 profile');
T::ok(str_starts_with($doc['endpoints']['events'], 'https://opnmgr.example.test/connect/v1/'), 'endpoints on the public origin');
$me = connect_installation_id();

// ---------------------------------------------------------------------------------------------------
// The simulated Clientst0r: an installation id, its keys per connection, its grants and what it received.
/** @var array<string, mixed> $CS the stand-in Clientst0r's state; later steps add keys the transport reads by reference */
$CS = ['installation_id' => Bytes::uuid4(), 'origin' => 'https://clientst0r.example.test', 'key' => null, 'conn' => Bytes::uuid4(),
       'pepper' => random_bytes(32), 'code' => null, 'opn_key' => null, 'received' => [], 'grants' => [], 'request' => null, 'approved' => false,
       'replay' => new MemoryReplayStore(), 'issuer' => Keys::generate()];
$csApp = ['type' => 'clientst0r', 'version' => '9.1.0', 'display_name' => 'Clientst0r', 'installation_id' => $CS['installation_id']];
$csDoc = fn() => ['protocol' => 'agit8or-connect', 'versions' => ['1'], 'app' => $csApp, 'extensions' => [CONNECT_PROFILE_EXTENSION => 1],
    'events' => ['connect.test', 'alert.raised', 'alert.updated', 'alert.resolved', 'opnmgr.firewall.inventory', 'opnmgr.firewall.health',
                 'opnmgr.vpn.status', 'opnmgr.security.posture', 'opnmgr.config.drift'],
    'capabilities' => [['scope' => 'connection:read', 'risk' => 'read', 'available' => true], ['scope' => 'events:publish', 'risk' => 'write', 'available' => true]],
    'endpoints' => ['pairing' => "{$CS['origin']}/connect/v1/pairing/requests", 'pairing_status' => "{$CS['origin']}/connect/v1/pairing/requests/{request_id}/status",
                    'token' => "{$CS['origin']}/connect/v1/token", 'events' => "{$CS['origin']}/connect/v1/events", 'health' => "{$CS['origin']}/connect/v1/health",
                    'capabilities' => "{$CS['origin']}/connect/v1/capabilities", 'test' => "{$CS['origin']}/connect/v1/test",
                    'jwks' => "{$CS['origin']}/connect/v1/connections/{connection_id}/jwks"]];
$GLOBALS['CONNECT_TEST_TRANSPORT'] = function (string $method, string $url, array $headers, ?string $body) use (&$CS, $csDoc, $csApp) {
    $h = [];
    foreach ($headers as $line) {
        [$k, $v] = array_map('trim', explode(':', $line, 2)) + [1 => ''];
        $h[$k] = $v;
    }
    $path = parse_url($url, PHP_URL_PATH);
    $json = fn(int $s, array $b) => ['status' => $s, 'body' => json_encode($b), 'headers' => []];
    try {
        if (parse_url($url, PHP_URL_HOST) === 'clientst0r3.example.test') {
            $o3 = 'https://clientst0r3.example.test';
            if ($path === '/.well-known/agit8or-connect') {
                $d = $csDoc();
                $d['app'] = $CS['app3'];
                foreach ($d['endpoints'] as $k => $v) {
                    $d['endpoints'][$k] = str_replace('clientst0r.example.test', 'clientst0r3.example.test', $v);
                }
                $d = \Agit8or\Connect\QuickConnect::extendDiscoveryDocument($d, $o3, null, ['qc-bootstrap' => [1], 'qc-source-binding' => [1]]);
                $d['extensions'][CONNECT_PROFILE_EXTENSION] = 1;
                return $json(200, $d);
            }
            if ($path === '/connect/v1/qc/exchange') {
                $x = Json::decode($body)['exchange'];
                $claims = \Agit8or\Connect\QuickConnect::verifyExchange($x, $h['DPoP'], "{$o3}/connect/v1/qc/exchange", $CS['qc_inv_claims'], $CS['qc_inv_jwk'],
                    $CS['qc_accept'], Bytes::sha256Hex($CS['qc_code']), time() + 120, $CS['app3']['installation_id'], $CS['replay']);
                $CS['qc_exchange'] = $x;
                $ack = Pairing::buildAck($CS['qc_key'], $CS['app3'], $claims['iss'], 'rq-3', $claims['jti'], $CS['qc_conn']);
                return ['status' => 202, 'body' => json_encode(['status' => 'pending_approval', 'request_id' => 'rq-3', 'ack' => $ack]), 'headers' => []];
            }
            return $json(404, ['error' => ['code' => 'not_found']]);
        }
        if ($path === '/.well-known/agit8or-connect') {
            $host = parse_url($url, PHP_URL_HOST);
            if ($host === 'clientst0r2.example.test') {
                $d = $csDoc();
                $d['app'] = $CS['app2'] ?? $d['app'];
                foreach ($d['endpoints'] as $k => $v) {
                    $d['endpoints'][$k] = str_replace('clientst0r.example.test', 'clientst0r2.example.test', $v);
                }
                return $json(200, $d);
            }
            return $json(200, $csDoc());
        }
        if ($path === '/connect/v1/pairing/requests') {
            $CS['request'] = Json::decode($body)['request'];
            [$claims, $jwk] = Pairing::verifyRequest($CS['request'], $CS['installation_id'], null);
            if (!Pairing::codeMatches($claims['pairing_code'], Pairing::hashCode($CS['code'], $CS['pepper']), $CS['pepper'])) {
                return $json(403, ['error' => ['code' => 'invalid_pairing_code', 'message' => 'x']]);
            }
            $CS['opn_key'] = Keys::fromJwk($jwk);
            $CS['opn_conn'] = $claims['connection_id'];
            $CS['jti'] = $claims['jti'];
            $CS['proposed'] = $claims['proposed_tenants'];
            $CS['key'] = Keys::generate();
            $ack = Pairing::buildAck($CS['key'], $csApp, $claims['iss'], 'rq-1', $claims['jti'], $CS['conn']);
            $CS['sas'] = Pairing::shortAuthenticationString(Pairing::transcriptHash($CS['request'], $claims['jti'], $claims['iss'], $jwk['kid'], $CS['installation_id'], Keys::thumbprint($CS['key'])));
            return ['status' => 202, 'body' => json_encode(['request_id' => 'rq-1', 'ack' => $ack]), 'headers' => []];
        }
        if (str_starts_with($path, '/connect/v1/pairing/requests/') ) {
            Pairing::verifyPoll(Json::decode($body)['proof'], $CS['opn_key'], connect_installation_id(), $CS['installation_id'], 'rq-1', $CS['replay']);
            if (!$CS['approved']) {
                return $json(200, ['status' => 'pending']);
            }
            $res = Pairing::buildResult($CS['key'], $CS['installation_id'], connect_installation_id(), 'rq-1', $CS['jti'], 'approved', $CS['conn'],
                ['connection:read', 'events:publish'], $CS['grants'], ['events:publish']);
            return $json(200, ['status' => 'approved', 'result' => $res]);
        }
        if ($path === '/connect/v1/token') {
            parse_str($body, $form);
            $tokenUrl = "{$CS['origin']}/connect/v1/token";
            Tokens::verifyClientAssertion($form['client_assertion'], [Keys::thumbprint($CS['opn_key']) => $CS['opn_key']], $CS['conn'], $tokenUrl, $CS['replay']);
            [$jkt] = Tokens::verifyDpopProof($h['DPoP'], 'POST', $tokenUrl, $CS['replay'], null, null, null, [Keys::thumbprint($CS['opn_key'])]);
            [$t] = Tokens::issueAccessToken($CS['issuer'], $CS['installation_id'], $CS['conn'], ['connection:read', 'events:publish'], $jkt);
            return $json(200, ['access_token' => $t, 'token_type' => 'DPoP', 'expires_in' => 300, 'scope' => 'connection:read events:publish']);
        }
        if ($path === '/connect/v1/capabilities') {
            [$t] = sscanf($h['Authorization'], 'DPoP %s');
            Tokens::authenticateResourceRequest($h['Authorization'], $h['DPoP'], 'GET', $url, $CS['installation_id'],
                fn() => [Keys::thumbprint($CS['issuer']) => $CS['issuer']->publicKey()], $CS['replay']);
            return $json(200, ['connection_id' => $CS['conn'], 'scopes' => ['connection:read', 'events:publish'],
                'tenants' => array_map(fn($g) => ['tenant' => $g['remote_tenant'], 'scopes' => $g['scopes']], $CS['grants'])]);
        }
        if (preg_match('#^/connect/v1/connections/([0-9a-f-]{36})/jwks$#', $path, $mm) && $mm[1] === $CS['conn']) {
            $signer = $CS['jwks_signer'] ?? $CS['key'];
            return $json(200, Keys::endorsedJwks($signer, $CS['jwks_keys'] ?? [$CS['key']->publicKey()], $CS['installation_id'], $CS['conn']));
        }
        if ($path === '/connect/v1/events') {
            [$eid] = Webhooks::verify($h, $body, [Keys::thumbprint($CS['opn_key']) => $CS['opn_key']], connect_installation_id(), $CS['installation_id'], $CS['conn']);
            $CS['received'][] = Json::decode($body);
            return $json(200, ['status' => 'accepted']);
        }
        return $json(404, ['error' => ['code' => 'not_found']]);
    } catch (ConnectError $e) {
        return $json($e->status, $e->asArray());
    }
};

// ---------------------------------------------------------------------------------------------------
T::group('We initiate pairing (code flow)');
db()->exec("DELETE FROM customers WHERE name IN ('__cx_alpha__','__cx_beta__')");
db()->exec("INSERT INTO customers (name) VALUES ('__cx_alpha__'),('__cx_beta__')");
$alpha = (int)db()->query("SELECT id FROM customers WHERE name = '__cx_alpha__'")->fetchColumn();
$beta = (int)db()->query("SELECT id FROM customers WHERE name = '__cx_beta__'")->fetchColumn();
register_shutdown_function(fn() => db()->exec("DELETE FROM customers WHERE name IN ('__cx_alpha__','__cx_beta__')"));
$CS['code'] = Pairing::generateCode();
T::eq('invalid_pairing_code', code_of(fn() => connect_initiate($CS['origin'], Pairing::generateCode(), [$alpha], 'tester')), 'a wrong code is refused by the peer');
$r = connect_initiate($CS['origin'], $CS['code'], [$alpha, $beta], 'tester');
$conn = connect_connection($r['connection_id']);
T::eq($CS['sas'], $r['sas'], 'both sides show the same SAS');
T::eq('awaiting_peer_approval', $conn['state'], 'waiting for the peer');
T::ok(count($CS['proposed']) === 2 && $CS['proposed'][0]['id'] === "cust-{$alpha}", 'offered customers proposed as cust-<id>');
T::eq('awaiting_peer_approval', connect_poll($conn['id']), 'poll: still pending');
// Clientst0r maps alpha only (org-7); beta stays unmapped.
$CS['grants'] = [['tenant' => 'org-7', 'remote_tenant' => "cust-{$alpha}", 'label' => '__cx_alpha__', 'scopes' => ['events:publish']]];
$CS['approved'] = true;
T::eq('awaiting_local_approval', connect_poll($conn['id']), 'poll: peer approved, our approval pending');
$conn = connect_connection($conn['id']);
T::eq('events:publish', $conn['peer_requested_scopes'], 'the peer asks for events:publish here');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM connect_tenant_grants WHERE connection_id = {$conn['id']} AND direction = 'peer' AND customer_id = {$alpha}")->fetchColumn(), 'peer grant for alpha recorded');
connect_approve($conn['id'], ['events:publish', 'customers:read'], [$alpha => 'org-7'], 'tester');
$conn = connect_connection($conn['id']);
T::eq('active', $conn['state'], 'active after both approvals');
T::eq('events:publish', $conn['local_scopes_granted'], 'only what the peer asked for is granted');
T::ok(connect_destination_for($conn['id']) !== null, 'its integration destination exists');

T::group('Test connection');
$t = connect_test($conn['id']);
T::eq(['pass', 'pass', 'pass', 'pass', 'pass'], array_values(array_map(fn($x) => $x['status'], $t)), 'discovery, token, permissions, customers and events all pass');
T::eq('connect.test', end($CS['received'])['type'] ?? null, 'a signed connect.test reached the peer');

// ---------------------------------------------------------------------------------------------------
T::group('Native connector: alerts');
$dest = connect_destination_for($conn['id']);
$connector = new OpnmgrConnectorAgit8orConnect();
$env = ['schema' => 'opnmanager.event', 'version' => 1, 'id' => Bytes::uuid4(), 'type' => 'incident.opened', 'occurred_at' => '2026-12-12T12:00:00Z',
        'customer' => ['id' => $alpha, 'name' => '__cx_alpha__'], 'firewall' => ['id' => 48, 'hostname' => 'branch-fw'],
        'incident' => ['id' => 1042, 'type' => 'firewall.offline', 'severity' => 'critical', 'status' => 'open', 'first_seen_at' => '2026-12-12T11:58:00Z', 'occurrence_count' => 1],
        'severity' => 'critical', 'summary' => 'Firewall branch-fw is offline', 'details' => ['minutes' => 12, 'nested' => ['x' => 1]]];
$before = count($CS['received']);
$res = $connector->deliver($dest, ['id' => 1], $env);
$got = end($CS['received']);
T::eq('success', $res['outcome'], 'delivered');
T::eq('alert.raised', $got['type'], 'incident.opened -> alert.raised');
T::eq("cust-{$alpha}", $got['tenant'], 'tenant is our own id for the customer');
T::eq([], connect_catalog()->validateEventData(CONNECT_PROFILE, 'alert.raised', $got['data']), 'data matches opnmgr.alert/1 exactly');
T::eq(['inc-1042', 'connectivity', 'firewall_offline', 'critical'], [$got['data']['incident_id'], $got['data']['category'], $got['data']['type'], $got['data']['severity']], 'mapped fields');
T::ok(!isset($got['data']['details']['nested']), 'non-scalar details are not sent');
T::eq('opnmgr:inc-1042', $got['correlation_id'], 'correlation id per incident');
foreach (['incident.acknowledged' => 'alert.updated', 'incident.resolved' => 'alert.resolved', 'incident.reopened' => 'alert.updated'] as $in => $outType) {
    $e2 = array_merge($env, ['id' => Bytes::uuid4(), 'type' => $in, 'incident' => array_merge($env['incident'], ['status' => $in === 'incident.resolved' ? 'resolved' : ($in === 'incident.acknowledged' ? 'acknowledged' : 'open')])]);
    $connector->deliver($dest, ['id' => 1], $e2);
    $last = end($CS['received']);
    T::eq($outType, $last['type'], "{$in} -> {$outType}");
    if ($in === 'incident.reopened') {
        T::eq(true, $last['data']['reopened'], 'reopened flag set');
    }
}
$n = count($CS['received']);
$res = $connector->deliver($dest, ['id' => 1], array_merge($env, ['id' => Bytes::uuid4(), 'customer' => ['id' => $beta, 'name' => '__cx_beta__']]));
T::ok($res['outcome'] === 'success' && count($CS['received']) === $n && str_contains($res['error'], 'not mapped'), 'an unmapped customer is never sent');
$res = $connector->deliver($dest, ['id' => 1], array_merge($env, ['id' => Bytes::uuid4(), 'customer' => null]));
T::ok(count($CS['received']) === $n, 'an event without a customer is not sent');
$res = $connector->deliver($dest, ['id' => 1], array_merge($env, ['id' => Bytes::uuid4(), 'type' => 'report.ready', 'incident' => null]));
T::ok(count($CS['received']) === $n, 'non-alert events are not this connector\'s');

// ---------------------------------------------------------------------------------------------------
T::group('Inbound ticket events');
$dk = '__cx_' . bin2hex(random_bytes(4));
db()->prepare("INSERT INTO alert_incidents (alert_type, severity, status, title, dedupe_key, dedupe_source, customer_id) VALUES ('firewall.offline','critical','open','t',?,?,?)")
    ->execute([$dk, $dk, $alpha]);
$incId = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->exec("DELETE FROM alert_incidents WHERE id = {$incId}"));
$ticket = function (string $type, int $rev, string $status, ?string $tenant = 'org-7', ?string $incident = null) use ($CS, $incId) {
    $data = ['schema' => 'clientst0r.ticket/1', 'incident_id' => $incident ?? "inc-{$incId}", 'revision' => $rev,
             'ticket' => ['number' => 'T-20931', 'status' => $status, 'acknowledged' => $status !== 'new', 'created_at' => 1767225620, 'updated_at' => 1767225620 + $rev,
                          'path' => '/tickets/20931/', 'priority' => 'critical']];
    return Webhooks::envelope($type, $tenant ?? '', $data, $CS['installation_id'], null, "opnmgr:inc-{$incId}");
};
$send = function (array $env, ?\Agit8or\Connect\PrivateKey $key = null, ?string $connHeader = null) use (&$CS, $req, $conn) {
    $body = Webhooks::body($env);
    $h = Webhooks::sign($key ?? $CS['key'], $connHeader ?? $conn['uuid'], $env['id'], $CS['installation_id'], connect_installation_id(), $body);
    return $req('POST', '/connect/v1/events', $h, $body);
};
[$st, , $b] = $send($ticket('clientst0r.ticket.created', 1, 'new'));
T::eq([200, 'accepted'], [$st, $b['status'] ?? null], 'ticket.created accepted');
$link = db()->query("SELECT * FROM integration_ticket_links WHERE incident_id = {$incId}")->fetch(PDO::FETCH_ASSOC);
T::ok($link && $link['external_id'] === 'T-20931' && $link['external_url'] === 'https://clientst0r.example.test/tickets/20931/', 'incident shows the ticket number and a link built from the verified origin');
$e = $ticket('clientst0r.ticket.acknowledged', 2, 'open');
$send($e);
[$st, , $b] = $send($e);
T::eq('duplicate', $b['status'] ?? null, 'a repeated event id is a duplicate');
[$st] = $send($ticket('clientst0r.ticket.status_changed', 1, 'open'));
T::eq('ignored', db()->query("SELECT state FROM connect_inbound_events WHERE event_type = 'clientst0r.ticket.status_changed' ORDER BY id DESC LIMIT 1")->fetchColumn(), 'an older revision is recorded but not applied');
$send($ticket('clientst0r.ticket.resolved', 5, 'resolved'));
T::eq('open', db()->query("SELECT status FROM alert_incidents WHERE id = {$incId}")->fetchColumn(), 'a resolved ticket NEVER resolves the incident');
T::eq('closed', db()->query("SELECT ticket_state FROM integration_ticket_links WHERE incident_id = {$incId}")->fetchColumn(), 'ticket workflow state recorded as closed');
[$st, , $b] = $send($ticket('clientst0r.ticket.created', 9, 'new', 'org-999'));
T::eq([403, 'tenant_not_granted'], [$st, $b['error']['code'] ?? null], 'an ungranted tenant is refused');
[$st, , $b] = $send($ticket('clientst0r.ticket.created', 9, 'new', "cust-{$alpha}"));
T::eq([403, 'tenant_not_granted'], [$st, $b['error']['code'] ?? null], 'our own id is never accepted as-is');
[$st, , $b] = $send($ticket('clientst0r.ticket.created', 9, 'new', 'org-7'), Keys::generate());
T::eq([401, 'invalid_signature'], [$st, $b['error']['code'] ?? null], 'an event signed by another key is refused');
[$st, , $b] = $send($ticket('clientst0r.ticket.created', 9, 'new'), null, Bytes::uuid4());
T::eq(401, $st, 'an unknown connection id is refused');
$evil = $ticket('clientst0r.ticket.created', 10, 'new');
$evil['data']['private_note'] = 'internal';
$evil['data']['ticket']['password'] = 'x';
[$st] = $send($evil);
$stored = db()->query("SELECT data FROM connect_inbound_events WHERE event_id = " . db()->quote($evil['id']))->fetchColumn();
T::ok($st === 200 && !str_contains((string)$stored, 'private_note') && !str_contains((string)$stored, 'password'), 'unknown members are dropped, never stored');
[$st, , $b] = $send(array_merge($ticket('clientst0r.ticket.created', 11, 'new'), ['data' => ['schema' => 'clientst0r.ticket/1']]));
T::eq([400, 'invalid_request'], [$st, $b['error']['code'] ?? null], 'data missing required members is refused (400)');
$other = $ticket('clientst0r.ticket.created', 12, 'new', 'org-7', 'inc-999999999');
[$st] = $send($other);
T::eq('ignored', db()->query("SELECT state FROM connect_inbound_events WHERE event_id = " . db()->quote($other['id']))->fetchColumn(), 'an incident id outside the tenant is ignored');
[$st, , $b] = $send(Webhooks::envelope('connect.test', '', [], $CS['installation_id']));
T::eq('accepted', $b['status'] ?? null, 'connect.test accepted');
[$st, , $b] = $send(array_merge(Webhooks::envelope('connect.test', '', [], $CS['installation_id']), ['origin' => $me]));
T::eq('ignored_loop', $b['status'] ?? null, 'origin == this installation is a loop');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM integration_events WHERE origin_destination_id IS NULL AND event_type LIKE 'incident.%' AND incident_id = {$incId} AND created_at > NOW() - INTERVAL 1 MINUTE")->fetchColumn(), 'ticket events cause no outbound alert events (no loop)');

// ---------------------------------------------------------------------------------------------------
T::group('Peer calls us with a token');
$tokenUrl = 'https://opnmgr.example.test/connect/v1/token';
$form = http_build_query(['grant_type' => 'client_credentials', 'client_assertion_type' => Tokens::CLIENT_ASSERTION_TYPE,
    'client_assertion' => Tokens::buildClientAssertion($CS['key'], $conn['uuid'], $tokenUrl)]);
[$st, , $tok] = $req('POST', '/connect/v1/token', ['DPoP' => Tokens::buildDpopProof($CS['key'], 'POST', $tokenUrl)], $form);
T::ok($st === 200 && ($tok['token_type'] ?? '') === 'DPoP', 'token issued for a client assertion + DPoP');
T::eq('events:publish', $tok['scope'] ?? null, 'only granted scopes');
$testUrl = 'https://opnmgr.example.test/connect/v1/test';
[$st, , $tr] = $req('POST', '/connect/v1/test', ['Authorization' => "DPoP {$tok['access_token']}", 'DPoP' => Tokens::buildDpopProof($CS['key'], 'POST', $testUrl, accessToken: $tok['access_token']),
    'Agit8or-Tenant' => 'org-7']);
T::ok($st === 200 && ($tr['tenant'] ?? '') === 'granted', 'test endpoint: token accepted, tenant granted');
[$st, , $cr] = $req('GET', '/connect/v1/capabilities', ['Authorization' => "DPoP {$tok['access_token']}", 'DPoP' => Tokens::buildDpopProof($CS['key'], 'GET', 'https://opnmgr.example.test/connect/v1/capabilities', accessToken: $tok['access_token'])]);
T::eq([403, 'insufficient_scope'], [$st, $cr['error']['code'] ?? null], 'capabilities need connection:read (not granted)');
[$st, , $jw] = $req('GET', "/connect/v1/connections/{$conn['uuid']}/jwks");
T::ok($st === 200 && count(Keys::verifyEndorsedJwks($jw, connect_public_keys($conn['id'], 'local'), $me, $conn['uuid'])) >= 1, 'endorsed JWKS verifies');
[$st, , $b] = $req('POST', '/connect/v1/token', ['DPoP' => Tokens::buildDpopProof(Keys::generate(), 'POST', $tokenUrl)], $form);
T::eq(401, $st, 'a proof by another key is refused (and the assertion is single use)');

// ---------------------------------------------------------------------------------------------------
T::group('The peer initiates (we respond)');
$inv = connect_create_invitation('tester');
$peerKey = Keys::generate();
$peerConn = Bytes::uuid4();
$csApp2 = array_merge($csApp, ['installation_id' => Bytes::uuid4()]);
$pairBody = function (string $code) use ($peerKey, $csApp2, $me, $peerConn) {
    [$jws] = Pairing::buildRequest($peerKey, $csApp2, $me, $code, $peerConn, 'https://clientst0r2.example.test/.well-known/agit8or-connect',
        ['events:publish'], [['id' => 'org-3', 'label' => '__cx_beta__']]);
    return json_encode(['request' => $jws]);
};
[$st, , $b] = $req('POST', '/connect/v1/pairing/requests', ['Content-Type' => 'application/json'], $pairBody(Pairing::generateCode()));
T::eq([403, 'invalid_pairing_code'], [$st, $b['error']['code'] ?? null], 'wrong code refused');
[$st, , $b] = $req('POST', '/connect/v1/pairing/requests', ['Content-Type' => 'application/json'], $raw = $pairBody($inv['code']));
T::ok($st === 202 && isset($b['ack'], $b['request_id']), 'right code: 202 with a signed ack');
[$ackClaims, $ackJwk] = Pairing::verifyAck($b['ack'], $csApp2['installation_id'], $me, Json::decode(base64_decode(strtr(explode('.', Json::decode($raw)['request'])[1], '-_', '+/')))['jti']);
$resp = connect_connection_by_uuid($ackClaims['connection_id']);
T::eq('awaiting_local_approval', $resp['state'], 'waits for our administrator');
[$st, , $b2] = $req('POST', '/connect/v1/pairing/requests', ['Content-Type' => 'application/json'], $pairBody($inv['code']));
T::eq(403, $st, 'the code works once');
$poll = fn() => $req('POST', "/connect/v1/pairing/requests/{$b['request_id']}/status", [], json_encode(['proof' => Pairing::buildPoll($peerKey, $csApp2['installation_id'], $me, $b['request_id'])]));
[$st, , $p1] = $poll();
T::eq('pending', $p1['status'] ?? null, 'poll: pending');
$CS['app2'] = array_merge($csApp2, ['installation_id' => Bytes::uuid4()]);
T::eq('identity_mismatch', code_of(fn() => connect_approve((int)$resp['id'], ['events:publish'], [$beta => 'org-3'], 'tester')), 'approval refused when the discovery identity differs from the signed request');
$CS['app2'] = $csApp2;
connect_approve((int)$resp['id'], ['events:publish'], [$beta => 'org-3'], 'tester');
$resp = connect_connection((int)$resp['id']);
T::ok($resp['peer_origin'] === 'https://clientst0r2.example.test' && (json_decode((string)$resp['peer_endpoints'], true)['events'] ?? '') === 'https://clientst0r2.example.test/connect/v1/events', 'responder learns the peer endpoints at approval');
[$st, , $p2] = $poll();
$result = Pairing::verifyResult($p2['result'], Keys::fromJwk($ackJwk), $csApp2['installation_id'], $me, $resp['request_jti']);
T::eq('approved', $result['status'], 'poll: signed approved result');
T::eq([['tenant' => "cust-{$beta}", 'remote_tenant' => 'org-3']], array_map(fn($g) => ['tenant' => $g['tenant'], 'remote_tenant' => $g['remote_tenant']], $result['tenant_grants']), 'result names the mapped customer');
$inv2 = connect_create_invitation('tester');
db()->exec("DELETE FROM connect_replay WHERE namespace LIKE 'rl-%'");
for ($i = 0; $i < 5; $i++) {
    $req('POST', '/connect/v1/pairing/requests', ['Content-Type' => 'application/json'], $pairBody(Pairing::generateCode()));
}
[$st, , $b] = $req('POST', '/connect/v1/pairing/requests', ['Content-Type' => 'application/json'], $pairBody($inv2['code']));
T::eq([403, 'pairing_locked'], [$st, $b['error']['code'] ?? null], 'five wrong codes burn every open invitation (the right code no longer works)');
for ($i = 0; $i < 12; $i++) {
    [$st] = $req('POST', '/connect/v1/pairing/requests', ['Content-Type' => 'application/json'], $pairBody(Pairing::generateCode()));
}
T::eq(429, $st, 'pairing submissions are rate limited per source address');

// ---------------------------------------------------------------------------------------------------
T::group('Quick Connect (OPNManager as initiator)');
use Agit8or\Connect\QuickConnect as QC;
$ourDoc = connect_discovery_document();
T::ok(!isset($ourDoc['extensions']['qc-diagnostics']) && !isset($ourDoc['endpoints']['qc_probe']),
    'our discovery does not advertise qc-diagnostics, whose qc_probe we do not serve');
T::eq(['qc-bootstrap' => [1], 'qc-source-binding' => [1]], array_intersect_key(QC::advertisedExtensions($ourDoc, connect_discovery_url()), QC::SUPPORTED_EXTENSIONS),
    'Quick Connect (responder endpoints included) is advertised only with endpoints on our own origin (tests/connect_qc_responder_test.php)');
T::eq('extension_not_negotiated', code_of(fn() => connect_qc_start($CS['origin'], ['203.0.113.10/32'], [], 'tester', 'sess-1')), 'a peer offering only the code flow gets no invitation');
T::eq('invalid_egress', code_of(fn() => connect_qc_start('https://clientst0r3.example.test', ['10.0.0.0/8'], [], 'tester', 'sess-1')), 'egress must be a valid, narrow, canonical address');
$CS['app3'] = array_merge($csApp, ['installation_id' => Bytes::uuid4()]);
$go = connect_qc_start('https://clientst0r3.example.test', ['203.0.113.10/32'], [$alpha], 'tester', 'sess-1');
$q = QC::parseQuery($go);
T::ok(str_starts_with($go, 'https://clientst0r3.example.test/agit8or-connect/qc-authorize?invitation=') && isset($q['invitation'], $q['state']), 'the browser is sent to the peer\'s qc_authorize with the invitation and state');
// The peer's administrator approves in the peer's own UI:
[$CS['qc_inv_claims'], $CS['qc_inv_jwk']] = QC::verifyInvitation($q['invitation'], 'https://clientst0r3.example.test', new MemoryReplayStore(), null, $CS['app3']['installation_id']);
T::eq(['203.0.113.10/32'], QC::egressNets($CS['qc_inv_claims']['egress']), 'the invitation declares our egress');
$CS['qc_key'] = Keys::generate();
$CS['qc_conn'] = Bytes::uuid4();
$CS['qc_code'] = QC::generateCode();
$CS['qc_accept'] = QC::buildAccept($CS['qc_key'], $CS['app3'], $CS['qc_inv_claims'], $q['invitation'], $CS['qc_conn'], 'https://clientst0r3.example.test',
    ['203.0.113.20/32'], $CS['qc_code']);   // signs qc-diagnostics too, which its discovery does not advertise
$back = QC::authorizationResponseUrl($CS['qc_inv_claims']['redirect_uri'], $q['state'], $CS['qc_code'], $CS['qc_accept']);
$backPath = parse_url($back, PHP_URL_PATH) . '?' . parse_url($back, PHP_URL_QUERY);
T::eq('state_mismatch', code_of(fn() => connect_qc_callback($backPath, 'another-session', 'tester')), 'the callback must come back to the session that started it');
T::eq('downgrade_detected', code_of(fn() => connect_qc_callback($backPath, 'sess-1', 'tester')), 'an accept signing extensions its discovery no longer advertises is refused (downgrade)');
$go2 = connect_qc_start('https://clientst0r3.example.test', ['203.0.113.10/32'], [$alpha], 'tester', 'sess-1');
$q = QC::parseQuery($go2);
[$CS['qc_inv_claims'], $CS['qc_inv_jwk']] = QC::verifyInvitation($q['invitation'], 'https://clientst0r3.example.test', new MemoryReplayStore(), null, $CS['app3']['installation_id']);
$CS['qc_code'] = QC::generateCode();
$CS['qc_accept'] = QC::buildAccept($CS['qc_key'], $CS['app3'], $CS['qc_inv_claims'], $q['invitation'], $CS['qc_conn'], 'https://clientst0r3.example.test', ['203.0.113.20/32'], $CS['qc_code'],
    ['qc-bootstrap' => [1], 'qc-source-binding' => [1]]);
$back = QC::authorizationResponseUrl($CS['qc_inv_claims']['redirect_uri'], $q['state'], $CS['qc_code'], $CS['qc_accept']);
$backPath = parse_url($back, PHP_URL_PATH) . '?' . parse_url($back, PHP_URL_QUERY);
$r = connect_qc_callback($backPath, 'sess-1', 'tester');
$peerSas = QC::sas(QC::transcriptFromMessages($q['invitation'], $CS['qc_accept'], $CS['qc_exchange']));
T::eq($peerSas, $r['sas'], 'both sides compute the same SAS from invitation, accept and exchange');
$qcConn = connect_connection($r['connection_id']);
T::ok($qcConn['state'] === 'awaiting_peer_approval' && $qcConn['flow'] === 'qc-bootstrap/1' && $qcConn['peer_installation_id'] === $CS['app3']['installation_id'], 'continues as v1: waiting for the peer\'s approval');
T::eq('state_mismatch', code_of(fn() => connect_qc_callback($backPath, 'sess-1', 'tester')), 'a replayed callback is refused');

// ---------------------------------------------------------------------------------------------------
T::group('State synchronisation (inventory, health, VPN, posture, drift)');
require_once TEST_ROOT . '/inc/connect/sync.php';
db()->prepare("INSERT INTO firewalls (hostname, ip_address, status, customer_id, last_checkin, platform_family, platform_os_version, agent_version, last_backup_at, last_backup_status)
               VALUES ('__cx_fw__', '198.51.100.70', 'online', ?, NOW(), 'opnsense', '26.7.2', '1.8.2', NOW(), 'ok')")->execute([$alpha]);
$fwS = (int)db()->lastInsertId();
db()->prepare("INSERT INTO firewalls (hostname, ip_address, status, customer_id, last_checkin) VALUES ('__cx_fw_beta__', '198.51.100.71', 'online', ?, NOW())")->execute([$beta]);
$fwB = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->exec("DELETE FROM firewalls WHERE id IN ({$fwS}, {$fwB})"));
db()->prepare("INSERT INTO firewall_gateways (firewall_id, name, status, latency_ms, loss_percent, is_default) VALUES (?, 'WAN_DHCP', 'online', 12.5, 0, 1)")->execute([$fwS]);
db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, status, rx_bytes, tx_bytes) VALUES (?, 'wireguard', 'HQ-Branch', 'up', 1000, 2000)")->execute([$fwS]);
db()->prepare("INSERT INTO config_drift (firewall_id, baseline_id, status, sections_changed, change_count) VALUES (?, 0, 'drifted', 'filter,nat', 3)")->execute([$fwS]);
register_shutdown_function(fn() => db()->exec("DELETE FROM firewall_gateways WHERE firewall_id = {$fwS}; DELETE FROM firewall_vpn_tunnels WHERE firewall_id = {$fwS}; DELETE FROM config_drift WHERE firewall_id = {$fwS}"));
$sent = function () use (&$CS) { return array_values(array_filter($CS['received'], fn($e) => str_starts_with($e['type'], 'opnmgr.'))); };
$n0 = count($sent());
connect_sync_run($conn['id']);
T::eq($n0, count($sent()), 'nothing is synchronised until enabled (off by default)');
connect_update($conn['id'], ['sync_inventory' => 1, 'sync_health' => 1, 'sync_vpn' => 1, 'sync_posture' => 1, 'sync_drift' => 1]);
$t1 = connect_sync_run($conn['id']);
$new = array_slice($sent(), $n0);
T::eq(5, count($new), 'all five kinds sent for the granted customer\'s firewall');
T::ok(count(array_filter($new, fn($e) => $e['tenant'] === "cust-{$alpha}")) === 5, 'tenant is our id for the granted customer');
T::ok(!array_filter($new, fn($e) => str_contains(json_encode($e['data']), '__cx_fw_beta__')), 'the ungranted customer\'s firewall is never sent');
$invalid = array_filter($new, fn($e) => connect_catalog()->validateEventData(CONNECT_PROFILE, $e['type'], $e['data']) !== []);
T::eq([], array_map(fn($e) => $e['type'], $invalid), 'every snapshot matches its profile schema exactly');
$byType = [];
foreach ($new as $e) { $byType[$e['type']] = $e['data']; }
T::eq('drifted', $byType['opnmgr.config.drift']['status'] ?? null, 'drift status');
T::eq(['filter', 'nat'], $byType['opnmgr.config.drift']['sections_changed'] ?? null, 'changed section names only');
T::ok(array_key_exists('geoip', $byType['opnmgr.security.posture']['controls']) && $byType['opnmgr.security.posture']['controls']['geoip'] === null, 'unassessed controls are unknown (null), not safe');
T::ok(array_key_exists('risk_score', $byType['opnmgr.security.posture']) && $byType['opnmgr.security.posture']['risk_score'] === null, 'no risk score is invented');
T::eq('up', $byType['opnmgr.vpn.status']['tunnels'][0]['status'] ?? null, 'VPN tunnel status');
T::ok(!isset($byType['opnmgr.firewall.inventory']['hardware']), 'hardware not shared without the opt-in');
$t2 = connect_sync_run($conn['id']);
T::eq([0, 5], [$t2['sent'], $t2['unchanged']], 'unchanged state is not re-sent');
db()->exec("UPDATE firewall_gateways SET status = 'down' WHERE firewall_id = {$fwS}");
db()->exec("DELETE FROM connect_sync_state WHERE kind = 'health' AND firewall_id = {$fwS}");
connect_sync_run($conn['id']);
$h = array_values(array_filter($sent(), fn($e) => $e['type'] === 'opnmgr.firewall.health'));
T::eq('down', end($h)['data']['gateways'][0]['status'] ?? null, 'a gateway change is sent');
connect_update($conn['id'], ['peer_events' => json_encode(['connect.test', 'alert.raised'])]);
$n1 = count($sent());
db()->exec("UPDATE config_drift SET status = 'match' WHERE firewall_id = {$fwS}");
connect_sync_run($conn['id']);
T::eq($n1, count($sent()), 'types the peer does not accept are never sent');
connect_update($conn['id'], ['peer_events' => json_encode($csDoc()['events'])]);
db()->prepare('UPDATE firewalls SET customer_id = ? WHERE id = ?')->execute([$beta, $fwS]);
$n2 = count($sent());
connect_sync_run($conn['id']);
$rm = array_slice($sent(), $n2);
T::ok(count($rm) === 1 && $rm[0]['data']['removed'] === true && $rm[0]['tenant'] === "cust-{$alpha}", 'a firewall that left the granted customer gets one removed=true under that customer, and nothing else');
$revs = array_map(fn($e) => $e['data']['revision'], array_values(array_filter($sent(), fn($e) => $e['type'] === 'opnmgr.firewall.inventory')));
T::eq($revs, array_values(array_unique($revs)) === $revs && $revs === array_values(array_filter($revs)) ? $revs : [], 'inventory revisions are monotonic');
T::ok($revs === array_values((function ($r) { sort($r); return $r; })($revs)), 'and increasing');
db()->prepare('UPDATE firewalls SET customer_id = ? WHERE id = ?')->execute([$alpha, $fwS]);

// ---------------------------------------------------------------------------------------------------
T::group('Mapping suggestions');
require_once TEST_ROOT . '/inc/connect/mapping.php';
db()->exec("INSERT INTO customers (name) VALUES ('__cx_gamma__ GmbH'),('__cx_dup__'),('__cx_dup2__')");
register_shutdown_function(fn() => db()->exec("DELETE FROM customers WHERE name IN ('__cx_gamma__ GmbH','__cx_dup__','__cx_dup2__')"));
$gamma = (int)db()->query("SELECT id FROM customers WHERE name = '__cx_gamma__ GmbH'")->fetchColumn();
$dup = (int)db()->query("SELECT id FROM customers WHERE name = '__cx_dup__'")->fetchColumn();
$sug = connect_mapping_suggestions($conn['id'], [['id' => 'org-11', 'label' => '__CX_GAMMA__, gmbh'], ['id' => 'org-12', 'label' => '__cx_dup__'], ['id' => 'org-13', 'label' => '__cx_dup__']]);
T::ok(($sug[$alpha]['tenant'] ?? '') === 'org-7' && $sug[$alpha]['confidence'] === 'high', 'the peer\'s own grant is suggested with high confidence');
T::ok(($sug[$gamma]['tenant'] ?? '') === 'org-11' && $sug[$gamma]['confidence'] === 'medium', 'a normalised name match (case, punctuation, legal suffix) is suggested at medium confidence');
T::ok(!isset($sug[$dup]), 'an ambiguous match (two peer tenants with the same name) is never suggested');
T::ok(!array_filter($sug, fn($x) => $x['tenant'] === 'org-99'), 'nothing is invented');

// ---------------------------------------------------------------------------------------------------
T::group('Routing templates');
require_once TEST_ROOT . '/inc/connect/routing.php';
T::eq([], connect_routes($conn['id']), 'no routing rule until an administrator adds one');
$rt = connect_routing_template_apply($conn['id'], 'critical', 'tester');
$routes = connect_routes($conn['id']);
T::ok($rt['created'] && count($routes) === 1 && $routes[0]['severities'] === 'critical', 'Critical events only: one rule, severity critical');
T::eq(false, connect_routing_template_apply($conn['id'], 'critical', 'tester')['created'], 'applying it again does nothing');
connect_routing_template_apply($conn['id'], 'security', 'tester', $alpha);
$sec = array_values(array_filter(connect_routes($conn['id']), fn($r) => str_contains($r['name'], 'Security')))[0] ?? null;
T::ok($sec && str_contains($sec['incident_types'], 'config.drift') && (int)$sec['customer_id'] === $alpha, 'Security events: drift, backup, certificates, auth failures; limited to one customer');
T::eq(false, connect_routing_template_apply($conn['id'], 'nonsense', 'tester')['ok'], 'unknown template refused');
db()->exec("DELETE FROM integration_routes WHERE name LIKE 'Connect #%'");

// ---------------------------------------------------------------------------------------------------
T::group('Peer key rotation');
$newKey = Keys::generate();
$CS['jwks_keys'] = [$CS['key']->publicKey(), $newKey->publicKey()];
db()->exec("DELETE FROM connect_replay WHERE namespace = 'jwks-refresh'");
[$st, , $b] = $send($ticket('clientst0r.ticket.status_changed', 30, 'open'), $newKey);
T::eq([200, 'accepted'], [$st, $b['status'] ?? null], 'an event signed with the peer\'s new key is accepted after fetching its endorsed JWKS');
$rogue = Keys::generate();
$CS['jwks_signer'] = $rogue;
$CS['jwks_keys'] = [$rogue->publicKey()];
db()->exec("DELETE FROM connect_replay WHERE namespace = 'jwks-refresh'");
[$st] = $send($ticket('clientst0r.ticket.status_changed', 31, 'open'), $rogue);
T::eq(401, $st, 'a key set endorsed by a key we do not trust is refused');
unset($CS['jwks_signer'], $CS['jwks_keys']);

// ---------------------------------------------------------------------------------------------------
T::group('Suspend, kill switch, revoke');
connect_suspend($conn['id'], 'tester');
[$st, , $b] = $send($ticket('clientst0r.ticket.created', 20, 'new'));
T::eq([403, 'connection_inactive'], [$st, $b['error']['code'] ?? null], 'suspended: events refused');
T::eq('retry', $connector->deliver($dest, ['id' => 1], array_merge($env, ['id' => Bytes::uuid4()]))['outcome'], 'suspended: outbound waits (retry), nothing sent');
connect_resume($conn['id'], 'tester');
connect_set_kill_switch(true, 'tester');
[$st, , $b] = $send($ticket('clientst0r.ticket.created', 21, 'new'));
T::eq([503, 'kill_switch'], [$st, $b['error']['code'] ?? null], 'kill switch: every API call 503');
[$st] = $req('GET', '/.well-known/agit8or-connect');
T::eq(200, $st, 'discovery still answers');
connect_set_kill_switch(false, 'tester');
T::eq('suspended', connect_connection($conn['id'])['state'], 'releasing the kill switch resumes nothing');
connect_resume($conn['id'], 'tester');
connect_revoke($conn['id'], 'tester', true);
T::eq('connect.connection.revoked', end($CS['received'])['type'] ?? null, 'disconnect notifies the peer first');
$conn = connect_connection($conn['id']);
T::eq('revoked', $conn['state'], 'revoked');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM connect_keys WHERE connection_id = {$conn['id']} AND private_key_enc IS NOT NULL")->fetchColumn(), 'private keys wiped');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM connect_tenant_grants WHERE connection_id = {$conn['id']} AND active = 1")->fetchColumn(), 'grants inactive');
T::eq('permanent', $connector->deliver($dest, ['id' => 1], array_merge($env, ['id' => Bytes::uuid4()]))['outcome'], 'revoked: deliveries stop permanently');
T::ok((int)db()->query("SELECT COUNT(*) FROM connect_inbound_events WHERE connection_id = {$conn['id']}")->fetchColumn() > 0, 'records are kept');

// ---------------------------------------------------------------------------------------------------
T::group('No credentials at rest or in the audit log');
$keysRaw = implode("\n", db()->query("SELECT CONCAT_WS(' ', public_jwk, private_key_enc) FROM connect_keys")->fetchAll(PDO::FETCH_COLUMN));
T::ok(!str_contains($keysRaw, '"d"') && !preg_match('/BEGIN [A-Z ]*PRIVATE/', $keysRaw), 'no plaintext private key in connect_keys');
$audit = implode("\n", db()->query("SELECT CONCAT_WS(' ', message, metadata) FROM audit_log WHERE action LIKE 'connect.%'")->fetchAll(PDO::FETCH_COLUMN));
T::ok($audit !== '' && !preg_match('/eyJ[A-Za-z0-9_-]{10,}\./', $audit) && !str_contains($audit, $inv['code']) && !str_contains($audit, $CS['code']), 'no tokens, JWS or pairing codes in audit entries');
T::ok(!str_contains((string)db()->query("SELECT GROUP_CONCAT(code_hash) FROM connect_pairing")->fetchColumn(), $inv['code']), 'pairing codes stored only as HMAC');


// ---------------------------------------------------------------------------------------------------
T::group('Connected Applications page lists only connectable applications (3.92.1)');
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "JBSWY3DPEHPK3PXP")')
    ->execute(['__cpage_' . bin2hex(random_bytes(3))]);
$cpUid = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->prepare('DELETE FROM users WHERE id = ?')->execute([$cpUid]));
$cpPage = call_endpoint('connected_applications.php', ['method' => 'GET', 'session' => ['user_id' => $cpUid, 'username' => 'u', 'role' => 'admin',
    'session_version' => 0, 'twofa_verified' => true, 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('b', 64)]]);
T::ok($cpPage['status'] === 200 && str_contains($cpPage['body'], 'Clientst0r'), 'Clientst0r is listed');
foreach (['Rem0te', 'Office Unbound', 'M0nitor', 'Depl0y', 'St0r '] as $other) {
    T::ok(!str_contains($cpPage['body'], '>' . trim($other) . ' <'), "{$other} (no integration with OPNManager) is not listed");
}

exit(T::summary());
