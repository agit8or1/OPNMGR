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
$CS = ['installation_id' => Bytes::uuid4(), 'origin' => 'https://clientst0r.example.test', 'key' => null, 'conn' => Bytes::uuid4(),
       'pepper' => random_bytes(32), 'code' => null, 'opn_key' => null, 'received' => [], 'grants' => [], 'request' => null, 'approved' => false,
       'replay' => new MemoryReplayStore(), 'issuer' => Keys::generate()];
$csApp = ['type' => 'clientst0r', 'version' => '9.1.0', 'display_name' => 'Clientst0r', 'installation_id' => $CS['installation_id']];
$csDoc = fn() => ['protocol' => 'agit8or-connect', 'versions' => ['1'], 'app' => $csApp, 'extensions' => [CONNECT_PROFILE_EXTENSION => 1],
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
        if ($path === '/.well-known/agit8or-connect') {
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
connect_approve((int)$resp['id'], ['events:publish'], [$beta => 'org-3'], 'tester');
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

exit(T::summary());
