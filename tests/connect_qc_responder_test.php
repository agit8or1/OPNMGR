<?php
/**
 * Quick Connect with OPNManager as the RESPONDER (qc-bootstrap/1 + qc-source-binding/1): the qc_authorize review page
 * (connect_qc_authorize.php), the qc_exchange endpoint and the temporary source rule (inc/connect/qc_responder.php),
 * driven by a simulated initiator built from the same PHP SDK, plus the published qc-*.json vectors
 * (tests/fixtures/agit8or-connect-qc) through OPNManager's own handlers.
 *
 * Simulated initiator only: no real peer was contacted.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/connect_qc_responder_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/connect/server.php';
require_once TEST_ROOT . '/inc/connect/pairing.php';
require_once TEST_ROOT . '/inc/connect/qc_responder.php';

use Agit8or\Connect\{Bytes, ConnectError, Json, Jws, Keys, Pairing, QuickConnect as QC, Tokens};

/** 'valid' when $fn returns, else the ConnectError code. */
function qc_code_of(callable $fn): string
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

const QCT_BASE = 'https://opnmgr.example.test';
$tables = ['connect_connections', 'connect_keys', 'connect_tenant_grants', 'connect_replay', 'connect_pairing', 'connect_qc_reviews', 'connect_qc_source_rules',
           'connect_mapping_history'];
$cleanup = function () use ($tables) {
    foreach ($tables as $t) {
        db()->exec("DELETE FROM {$t}");
    }
    db()->exec("DELETE FROM integration_destinations WHERE type = 'agit8or_connect'");
    db()->exec("DELETE FROM settings WHERE name LIKE 'connect\\_%'");
    db()->exec("INSERT INTO settings (name, value) VALUES ('connect_enabled','0'),('connect_kill_switch','0'),('connect_public_base_url','" . QCT_BASE . "')");
    db()->exec("DELETE FROM users WHERE username LIKE '\\_\\_qcresp\\_%'");
};
$cleanup();
register_shutdown_function($cleanup);

// Accounts for the page: an administrator and a technician (connect.manage is admin-only).
$csrf = bin2hex(random_bytes(32));
$mkUser = function (string $role) use ($csrf): array {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__qcresp_' . $role . '_' . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    return ['user_id' => $uid, 'username' => "qc-{$role}-{$uid}", 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
};
$admin = $mkUser('admin');
$tech = $mkUser('technician');
$page = fn(array $session, array $opt = []) => call_endpoint('connect_qc_authorize.php', $opt + ['session' => $session]);
$dispatch = fn(string $m, string $path, array $headers = [], string $body = '', string $ip = '203.0.113.10') =>
    connect_dispatch(['method' => $m, 'path' => $path, 'headers' => array_change_key_case($headers, CASE_LOWER), 'body' => $body, 'ip' => $ip]);

// ---------------------------------------------------------------------------------------------------
// The simulated initiator (A): its installation, per-attempt key, PKCE verifier and state, and its discovery.
$A = ['id' => Bytes::uuid4(), 'base' => 'https://msp-a.example.test', 'egress' => ['203.0.113.10/32']];
$appA = ['type' => 'clientst0r', 'version' => '9.2.0', 'display_name' => 'MSP A Desk', 'installation_id' => $A['id']];
$discoveryId = $A['id'];
$GLOBALS['CONNECT_TEST_TRANSPORT'] = function (string $method, string $url, array $headers, ?string $body) use (&$discoveryId, $A, $appA) {
    if (parse_url($url, PHP_URL_HOST) === 'msp-a.example.test' && parse_url($url, PHP_URL_PATH) === '/.well-known/agit8or-connect') {
        $b = $A['base'] . '/connect/v1';
        return ['status' => 200, 'headers' => [], 'body' => json_encode(['protocol' => 'agit8or-connect', 'versions' => ['1'],
            'app' => array_merge($appA, ['installation_id' => $discoveryId]),
            'endpoints' => ['pairing' => "{$b}/pairing/requests", 'pairing_status' => "{$b}/pairing/requests/{request_id}/status", 'token' => "{$b}/token",
                            'events' => "{$b}/events", 'health' => "{$b}/health", 'jwks' => "{$b}/connections/{connection_id}/jwks"]])];
    }
    return ['status' => 404, 'headers' => [], 'body' => '{"error":{"code":"not_found"}}'];
};
/** A new attempt at A. Overrides change the invitation the way an attacker or a broken peer would. */
$attempt = function (array $o = []) use ($A, $appA): array {
    $key = Keys::generate();
    $verifier = QC::generatePkceVerifier();
    $state = QC::generateState();
    // Every attempt is a different initiator installation unless it names one (an installation pairs once).
    $app = array_merge($appA, ['installation_id' => $o['id'] ?? Bytes::uuid4()]);
    [$inv, $claims] = QC::buildInvitation($key, $app, $o['aud'] ?? QCT_BASE, Bytes::uuid4(), $A['base'], $o['redirect_uri'] ?? $A['base'] . '/connect_qc_callback.php',
        $A['egress'], ['connection:read', 'events:publish', 'bogus:scope'], QC::pkceChallenge($verifier), QC::generateNonce(), $o['responder'] ?? null,
        $o['extensions'] ?? ['qc-bootstrap' => [1], 'qc-source-binding' => [1]]);
    if (isset($o['claims'])) {
        // Re-signed with changed claims (as a peer could): the signature is valid, the content is not.
        $claims = array_merge($claims, $o['claims']);
        $jwk = Keys::publicJwk($key);
        $inv = Jws::sign($key, ['alg' => 'EdDSA', 'typ' => QC::TYP_INVITATION, 'kid' => $jwk['kid'], 'jwk' => $jwk], $claims);
    }
    return ['key' => $key, 'verifier' => $verifier, 'state' => $state, 'inv' => $inv, 'claims' => $claims, 'app' => $app,
            'query' => 'invitation=' . $inv . '&state=' . $state];
};
$resetRate = fn() => db()->exec("DELETE FROM connect_replay WHERE namespace LIKE 'rl-%'");
$reviewIdOf = fn(string $html) => preg_match('/name="review" value="([^"]+)"/', $html, $m) ? html_entity_decode($m[1]) : '';
$continueOf = fn(string $html) => preg_match('/href="([^"]+)" id="qc-continue"/', $html, $m) ? html_entity_decode($m[1]) : '';
/** A builds and posts the exchange. */
$exchange = function (array $att, array $back, array $o = []) use ($A, $dispatch): array {
    [$x, $xc] = QC::buildExchange($o['sign_key'] ?? $att['key'], $att['claims'], $back['accept_claims'], $back['accept'], $o['code'] ?? $back['code'],
        $o['verifier'] ?? $att['verifier'], $att['app'], $A['base'] . '/.well-known/agit8or-connect', ['connection:read', 'events:publish'],
        [['id' => 'org-7', 'label' => 'Customer Seven']]);
    $url = QCT_BASE . '/connect/v1/qc/exchange';
    $dpop = array_key_exists('dpop', $o) ? $o['dpop'] : Tokens::buildDpopProof($o['dpop_key'] ?? $att['key'], 'POST', $o['dpop_url'] ?? $url);
    $h = ['Content-Type' => 'application/json'] + ($dpop !== null ? ['DPoP' => $dpop] : []);
    [$st, , $b] = $dispatch('POST', '/connect/v1/qc/exchange', $h, json_encode(['exchange' => $x]), $o['ip'] ?? '203.0.113.10');
    return ['status' => $st, 'body' => is_array($b) ? $b : [], 'code' => is_array($b) && isset($b['error']['code']) ? $b['error']['code'] : null,
            'jws' => $x, 'claims' => $xc, 'dpop' => $dpop, 'headers' => $h];
};
/** Review and approve in-process (the page is driven through call_endpoint below). Returns what A's callback sees. */
$authorise = function (array $att, string $sessionToken = '', array $egress = ['198.51.100.20/32']) use ($admin, $csrf): array {
    $sessionToken = $sessionToken ?: $csrf;
    $view = connect_qc_review_open($att['query'], $admin['user_id'], $sessionToken);
    $url = connect_qc_review_decide($view['review_id'], $admin['user_id'], $sessionToken, true, $egress, 'tester');
    $q = QC::parseQuery($url);
    $back = QC::parseAuthorizationResponse($url, $att['state']);
    [$acc] = QC::verifyAccept($back['accept'], $att['claims'], $att['inv'], $back['code']);
    return ['url' => $url, 'accept' => $back['accept'], 'code' => $back['code'], 'accept_claims' => $acc, 'q' => $q];
};

// ---------------------------------------------------------------------------------------------------
T::group('Off by default');
$att = $attempt(['id' => $A['id']]);
$r = $page($admin, ['method' => 'GET', 'server' => ['QUERY_STRING' => $att['query']]]);
T::eq(404, $r['status'], 'qc_authorize answers 404 while Connect is off');
[$st] = $dispatch('POST', '/connect/v1/qc/exchange', [], '{"exchange":"x"}');
T::eq(404, $st, 'qc_exchange answers 404 while Connect is off');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM connect_qc_reviews')->fetchColumn(), 'and nothing was recorded');
connect_set_setting('connect_enabled', '1');

T::group('Discovery advertises the responder');
$doc = connect_discovery_document();
T::eq(QCT_BASE . '/connect_qc_authorize.php', $doc['endpoints']['qc_authorize'] ?? null, 'qc_authorize is the review page on our origin');
T::eq(QCT_BASE . '/connect/v1/qc/exchange', $doc['endpoints']['qc_exchange'] ?? null, 'qc_exchange on the Connect API');
T::eq('1.1', $doc['revision'] ?? null, 'revision 1.1');
T::eq([1], (array)($doc['extensions'][CONNECT_PROFILE_EXTENSION] ?? null), 'the profile is still advertised');
T::eq(['1'], $doc['versions'], 'versions stay ["1"] (v1 peers unaffected)');
T::eq(QC::BOOTSTRAP_ID, QC::pairingFlow(QC::negotiateExtensions(QC::advertisedExtensions($doc, connect_discovery_url()))),
    'an initiator reading our discovery negotiates qc-bootstrap/1');
[$st, , $served] = $dispatch('GET', '/.well-known/agit8or-connect');
T::eq([200, $doc['endpoints']['qc_exchange']], [$st, $served['endpoints']['qc_exchange'] ?? null], 'served by the front controller');

// ---------------------------------------------------------------------------------------------------
T::group('qc_authorize page: permission, CSRF, review and redirect');
$r = $page($tech, ['method' => 'GET', 'server' => ['QUERY_STRING' => $att['query']]]);
T::ok(in_array($r['status'], [302, 403], true) && !str_contains($r['body'], 'name="review"'), 'a technician (no connect.manage) gets no review (HTTP ' . $r['status'] . ')');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM connect_qc_reviews')->fetchColumn(), 'and the invitation was not even verified or recorded');
$r = call_endpoint('connect_qc_authorize.php', ['method' => 'GET', 'server' => ['QUERY_STRING' => $att['query']]]);
T::ok($r['status'] === 302 && !str_contains($r['body'], 'name="review"'), 'signed out: sent to sign in');
$r = $page($admin, ['method' => 'GET', 'server' => ['QUERY_STRING' => $att['query']]]);
$rid = $reviewIdOf($r['body']);
T::ok($r['status'] === 200 && $rid !== '', 'an administrator sees the review');
T::ok(str_contains($r['body'], 'MSP A Desk') && str_contains($r['body'], 'https://msp-a.example.test') && str_contains($r['body'], '203.0.113.10/32'),
    'it shows the initiator, its address and its declared egress');
T::ok(str_contains($r['body'], 'bogus:scope') && str_contains($r['body'], 'will not be granted'), 'unknown scopes are listed and marked as never granted');
T::ok(!str_contains($r['body'], $att['verifier']) && !str_contains($r['body'], explode('.', $att['inv'])[2]), 'no verifier or signature on the page');
$r2 = $page($admin, ['method' => 'GET', 'server' => ['REQUEST_URI' => '/connect_qc_authorize.php?' . $att['query'], 'QUERY_STRING' => $att['query']]]);
T::ok($r2['status'] === 200 && $reviewIdOf($r2['body']) !== '', 'reloading in the same session re-displays the review (the invitation jti is single use)');
$rid = $reviewIdOf($r2['body']);
T::eq(1, (int)db()->query('SELECT COUNT(*) FROM connect_qc_reviews')->fetchColumn(), 'one review row for that invitation');
$r = $page($admin, ['method' => 'POST', 'post' => ['review' => $rid, 'decision' => 'approve', 'egress' => '198.51.100.20/32']]);
T::ok($r['status'] === 400 && str_contains($r['body'], 'CSRF'), 'approve without the CSRF token is refused');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => str_repeat('0', 64), 'review' => $rid, 'decision' => 'approve', 'egress' => '198.51.100.20/32']]);
T::eq(400, $r['status'], 'approve with a wrong CSRF token is refused');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM connect_connections')->fetchColumn(), 'nothing was created by the refused posts');
$r = $page($tech, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'review' => $rid, 'decision' => 'approve', 'egress' => '198.51.100.20/32']]);
T::ok(in_array($r['status'], [302, 403], true) && (int)db()->query('SELECT COUNT(*) FROM connect_connections')->fetchColumn() === 0, 'a technician cannot approve');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'review' => $rid, 'decision' => 'approve', 'egress' => '10.0.0.0/8']]);
T::ok($r['status'] === 400 && str_contains($r['body'], 'outbound address'), 'an invalid own egress is refused and the review stays open');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'review' => $rid, 'decision' => 'approve', 'egress' => '198.51.100.20/32']]);
$back = $continueOf($r['body']);
T::eq(303, $r['status'], 'approve answers 303');
T::ok(str_starts_with($back, $att['claims']['redirect_uri'] . '?accept='), 'to the exact signed redirect_uri, with accept, code and state in that order');
$resp = QC::parseAuthorizationResponse($back, $att['state']);
T::eq($att['state'], $resp['state'], 'state returned unchanged');
[$acc, $accJwk] = QC::verifyAccept($resp['accept'], $att['claims'], $att['inv'], $resp['code']);
T::ok($acc['iss'] === connect_installation_id() && QC::originOf($acc['base']) === QCT_BASE && QC::egressNets($acc['egress']) === ['198.51.100.20/32'],
    'the accept verifies at the initiator: our id, our base, our declared egress');
T::eq(QC::BOOTSTRAP_ID, QC::pairingFlow(QC::checkDiscoveredIdentity($acc, $doc, connect_discovery_url())), 'the initiator\'s identity and downgrade checks pass against our discovery');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'review' => $rid, 'decision' => 'approve', 'egress' => '198.51.100.20/32']]);
T::eq(400, $r['status'], 'a review is decided once');
$conn = db()->query("SELECT * FROM connect_connections ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($conn['role'] === 'responder' && $conn['flow'] === 'qc-bootstrap/1' && $conn['state'] === 'pending_pairing', 'a pending responder connection exists');
$rule = db()->query('SELECT * FROM connect_qc_source_rules ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
T::eq(['203.0.113.10/32'], json_decode($rule['nets'], true), 'the temporary rule admits exactly the invitation egress');
T::ok((int)$rule['expires_at'] <= time() + QC::TEMPORARY_RULE_TTL && (int)$rule['expires_at'] > time() + 800, 'for at most 15 minutes');
$grant = db()->query("SELECT * FROM connect_pairing WHERE kind = 'qc_responder' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($grant['code_hash'] === Bytes::sha256Hex($resp['code']) && !str_contains((string)$grant['data'], $resp['code']), 'the code is stored only as its SHA-256');
$pageBack = ['accept' => $resp['accept'], 'code' => $resp['code'], 'accept_claims' => $acc];
$pageAtt = $att;

// ---------------------------------------------------------------------------------------------------
T::group('qc_exchange: source layer first, then PKCE, DPoP and single use');
$x = $exchange($pageAtt, $pageBack, ['ip' => '198.51.100.99']);
T::eq([403, 'source_not_authorised'], [$x['status'], $x['code']], 'an address outside the declared egress is refused before anything is verified');
$x = $exchange($pageAtt, $pageBack, ['code' => QC::generateCode()]);
T::eq([403, 'source_not_authorised'], [$x['status'], $x['code']], 'an unknown code gets the same answer (reveals nothing)');
$x = $exchange($pageAtt, $pageBack, ['dpop' => null]);
T::eq('invalid_dpop_proof', $x['code'], 'a missing DPoP proof is refused');
$x = $exchange($pageAtt, $pageBack, ['dpop_key' => Keys::generate()]);
T::eq('invalid_dpop_proof', $x['code'], 'a DPoP proof by another key is refused (bound to the invitation key)');
$x = $exchange($pageAtt, $pageBack, ['dpop_url' => QCT_BASE . '/connect/v1/token']);
T::eq('invalid_dpop_proof', $x['code'], 'a DPoP proof for another URL is refused');
$x = $exchange($pageAtt, $pageBack, ['dpop' => Tokens::buildDpopProof($pageAtt['key'], 'POST', QCT_BASE . '/connect/v1/qc/exchange', time() - 600)]);
T::eq('invalid_dpop_proof', $x['code'], 'a DPoP proof outside the iat window is refused');
$x = $exchange($pageAtt, $pageBack, ['verifier' => QC::generatePkceVerifier()]);
T::eq([400, 'pkce_mismatch'], [$x['status'], $x['code']], 'a wrong PKCE verifier is refused');
$x = $exchange($pageAtt, $pageBack, ['sign_key' => Keys::generate()]);
T::eq('key_mismatch', $x['code'], 'an exchange not signed by the invitation key is refused');
T::eq('pending_pairing', connect_connection((int)$conn['id'])['state'], 'none of the refusals consumed the code');
$ok = $exchange($pageAtt, $pageBack);
T::eq(202, $ok['status'], 'the exchange is accepted (202)');
T::eq('pending_approval', $ok['body']['status'] ?? null, 'answered as the v1 pairing request');
[$ack, $ackJwk] = Pairing::verifyAck($ok['body']['ack'], $A['id'], connect_installation_id(), $ok['claims']['jti']);
QC::checkAckKey($ackJwk, $accJwk);
T::ok(true, 'the v1 ack verifies and its key is the accept key');
$conn = connect_connection((int)$conn['id']);
$sasA = QC::sas(QC::transcriptFromMessages($pageAtt['inv'], $pageBack['accept'], $ok['jws']));
T::eq($sasA, $conn['sas'], 'both sides compute the same SAS');
T::ok($conn['state'] === 'awaiting_local_approval' && $conn['peer_installation_id'] === $A['id'] && $conn['peer_connection_id'] === $pageAtt['claims']['attempt'],
    'the connection waits for our administrator (v1 from here)');
T::eq('https://msp-a.example.test/.well-known/agit8or-connect', $conn['peer_discovery_url'], 'the initiator discovery is read from the invitation base');
T::eq('203.0.113.10', db()->query("SELECT observed_source FROM connect_qc_source_rules WHERE connection_id = {$conn['id']}")->fetchColumn(), 'the observed source is recorded next to the declaration');
[$st, , $b] = $dispatch('POST', '/connect/v1/qc/exchange', $ok['headers'], json_encode(['exchange' => $ok['jws']]));
T::eq('replayed', $b['error']['code'] ?? null, 'the same request again is a replay');
$x = $exchange($pageAtt, $pageBack);
T::eq('code_used', $x['code'], 'a new exchange with the same code is refused (code_used)');

// ---------------------------------------------------------------------------------------------------
T::group('Continues as v1: approval, poll, credentials, source binding');
$pollUrl = '/connect/v1/pairing/requests/' . $ok['body']['request_id'] . '/status';
$poll = fn(string $ip) => $dispatch('POST', $pollUrl, ['Content-Type' => 'application/json'],
    json_encode(['proof' => Pairing::buildPoll($pageAtt['key'], $A['id'], connect_installation_id(), $ok['body']['request_id'])]), $ip);
[$st, , $b] = $poll('198.51.100.99');
T::eq([403, 'source_not_authorised'], [$st, $b['error']['code'] ?? null], 'pairing_status from outside the egress is refused while the rule is live');
[$st, , $b] = $poll('203.0.113.10');
T::eq([200, 'pending'], [$st, $b['status'] ?? null], 'pairing_status from the egress: pending');
$discoveryId = Bytes::uuid4();
T::eq('identity_mismatch', qc_code_of(fn() => connect_approve((int)$conn['id'], ['connection:read'], [], 'tester')),
    'approval reads the initiator discovery and refuses another installation id');
$discoveryId = $A['id'];
connect_approve((int)$conn['id'], ['connection:read', 'events:publish', 'bogus:scope'], [], 'tester');
$conn = connect_connection((int)$conn['id']);
T::ok($conn['state'] === 'active' && $conn['local_scopes_granted'] === 'connection:read events:publish', 'approved: active, unknown scope not granted');
[$st, , $b] = $poll('203.0.113.10');
$res = Pairing::verifyResult($b['result'], Keys::fromJwk($ackJwk), $A['id'], connect_installation_id(), $ok['claims']['jti']);
T::eq('approved', $res['status'], 'the initiator receives the signed approved result');
$tokenUrl = QCT_BASE . '/connect/v1/token';
$tokenReq = fn(string $ip) => $dispatch('POST', '/connect/v1/token', ['Content-Type' => 'application/x-www-form-urlencoded', 'DPoP' => Tokens::buildDpopProof($pageAtt['key'], 'POST', $tokenUrl)],
    http_build_query(['grant_type' => 'client_credentials', 'client_id' => $conn['uuid'], 'client_assertion_type' => Tokens::CLIENT_ASSERTION_TYPE,
                      'client_assertion' => Tokens::buildClientAssertion($pageAtt['key'], $conn['uuid'], $tokenUrl)]), $ip);
[$st, , $b] = $tokenReq('198.51.100.99');
T::eq([403, 'source_not_authorised'], [$st, $b['error']['code'] ?? null], 'the first token request from outside the egress is refused while the rule is live');
[$st, , $tok] = $tokenReq('203.0.113.10');
T::ok($st === 200 && is_string($tok['access_token'] ?? null) && ($tok['token_type'] ?? '') === 'DPoP', 'the initiator obtains a DPoP-bound token with the paired key (same credentials as the code flow)');
$testUrl = QCT_BASE . '/connect/v1/test';
$call = fn(string $ip) => $dispatch('POST', '/connect/v1/test', ['Authorization' => 'DPoP ' . $tok['access_token'],
    'DPoP' => Tokens::buildDpopProof($pageAtt['key'], 'POST', $testUrl, accessToken: $tok['access_token'])], '', $ip);
[$st, , $b] = $call('198.51.100.99');
T::eq([403, 'source_not_authorised'], [$st, $b['error']['code'] ?? null], 'an authenticated call from outside the egress is refused (binding check)');
[$st, , $b] = $call('203.0.113.10');
T::ok($st === 200 && ($b['ok'] ?? false) === true && ($b['connection_id'] ?? '') === $conn['uuid'], 'the credentials work: authenticated test call answered');
db()->prepare('UPDATE connect_qc_source_rules SET expires_at = ? WHERE connection_id = ?')->execute([time() - 1, $conn['id']]);
T::eq([], connect_qc_live_rules((int)$conn['id']), 'the rule expires by itself');
[$st] = $call('198.51.100.99');
T::eq(200, $st, 'after expiry the connection is authenticated like any pairing-code connection (no installation-wide source policy in OPNManager)');

// ---------------------------------------------------------------------------------------------------
T::group('Expiry and rollback');
$resetRate();
$att2 = $attempt();
$back2 = $authorise($att2);
$c2 = (int)db()->query('SELECT MAX(id) FROM connect_connections')->fetchColumn();
[$x2] = QC::buildExchange($att2['key'], $att2['claims'], $back2['accept_claims'], $back2['accept'], $back2['code'], $att2['verifier'], $att2['app'],
    $A['base'] . '/.well-known/agit8or-connect', [], []);
$xreq = fn(int $at) => ['method' => 'POST', 'path' => '/connect/v1/qc/exchange', 'ip' => '203.0.113.10', 'body' => json_encode(['exchange' => $x2]),
    'headers' => ['dpop' => Tokens::buildDpopProof($att2['key'], 'POST', QCT_BASE . '/connect/v1/qc/exchange', $at)]];
// The same code, presented after its 120 seconds (B's clock): code_expired, the source rule still live.
T::eq('code_expired', qc_code_of(fn() => connect_qc_handle_exchange($xreq(time() + QC::CODE_TTL), time() + QC::CODE_TTL)), 'an expired code is refused (code_expired)');
T::eq('pending_pairing', connect_connection($c2)['state'], 'the refusal changed nothing');
T::eq(1, connect_qc_expire_stale(time() + QC::CODE_TTL), 'the attempt whose code expired is failed by the sweep');
$c2row = connect_connection($c2);
$keys = db()->query("SELECT COUNT(*) FROM connect_keys WHERE connection_id = {$c2} AND private_key_enc IS NOT NULL")->fetchColumn();
T::ok($c2row['state'] === 'expired' && (int)$keys === 0 && connect_qc_live_rules($c2) === [], 'state expired, K_B wiped, temporary rule removed');
T::eq('source_not_authorised', qc_code_of(fn() => connect_qc_handle_exchange($xreq(time()))), 'and the exchange is no longer admitted from anywhere');
$att3 = $attempt();
$back3 = $authorise($att3);
[$x3] = QC::buildExchange($att3['key'], $att3['claims'], $back3['accept_claims'], $back3['accept'], $back3['code'], $att3['verifier'], $att3['app'],
    $A['base'] . '/.well-known/agit8or-connect', [], []);
$at = time() + QC::TEMPORARY_RULE_TTL + 1;
T::eq('source_not_authorised', qc_code_of(fn() => connect_qc_handle_exchange(['method' => 'POST', 'path' => '/x', 'ip' => '203.0.113.10', 'body' => json_encode(['exchange' => $x3]),
    'headers' => ['dpop' => Tokens::buildDpopProof($att3['key'], 'POST', QCT_BASE . '/connect/v1/qc/exchange', $at)]], $at)), 'after TEMPORARY_RULE_TTL the rule no longer admits the exchange');
$ok3 = $exchange($att3, $back3);
T::eq(202, $ok3['status'], 'within the window it does');
$c3 = (int)db()->query('SELECT MAX(id) FROM connect_connections')->fetchColumn();
connect_approve($c3, [], [], 'tester', true);
T::ok(connect_connection($c3)['state'] === 'rejected' && connect_qc_live_rules($c3) === [], 'rejecting the pairing removes the temporary rule');

// ---------------------------------------------------------------------------------------------------
T::group('Invitation refusals (no redirect)');
$resetRate();
$open = fn(array $a, string $session = '') => qc_code_of(fn() => connect_qc_review_open($a['query'], $admin['user_id'], $session ?: $csrf));
$bad = $attempt(['redirect_uri' => 'https://evil.example.test/cb']);
T::eq('invalid_redirect_uri', $open($bad), 'a redirect_uri off the initiator origin is refused');
$r = $page($admin, ['method' => 'GET', 'server' => ['QUERY_STRING' => $attempt(['redirect_uri' => 'https://evil.example.test/cb'])['query']]]);
T::ok($r['status'] === 400 && str_contains($r['body'], 'invalid_redirect_uri') && $continueOf($r['body']) === '' && !str_contains($r['body'], 'evil.example.test/cb?'),
    'the page shows the refusal and does not redirect');
T::eq('invalid_request', $open($attempt(['extensions' => ['qc-bootstrap' => [1]]])), 'an invitation without qc-source-binding is refused (downgrade)');
T::eq('unsupported_version', $open($attempt(['claims' => ['protocol' => 'agit8or-connect/1']])), 'a 1.1 invitation claiming agit8or-connect/1 is refused');
T::eq('invalid_request', $open($attempt(['claims' => ['code_challenge_method' => 'plain']])), 'PKCE other than S256 is refused');
T::eq('wrong_audience', $open($attempt(['aud' => 'https://other.example.test'])), 'an invitation for another origin is refused');
T::eq('wrong_audience', $open($attempt(['responder' => Bytes::uuid4()])), 'an invitation naming another installation is refused');
T::eq('invitation_expired', $open($attempt(['claims' => ['iat' => time() - 900, 'exp' => time() - 300]])), 'an expired invitation is refused');
T::eq('invalid_egress', $open($attempt(['claims' => ['egress' => [['net' => '0.0.0.0/0', 'note' => '']]]])), 'an allow-all egress is refused');
$resetRate();
$rep = $attempt();
T::eq('valid', $open($rep), 'a fresh invitation opens');
T::eq('invitation_used', $open($rep, bin2hex(random_bytes(32))), 'the same invitation in another session is a replay (invitation_used)');
T::eq('invalid_request', qc_code_of(fn() => connect_qc_review_open($rep['query'] . '&state=' . $rep['state'], $admin['user_id'], $csrf)), 'a repeated parameter is refused');
T::eq('invalid_request', qc_code_of(fn() => connect_qc_review_open('invitation=' . $rep['inv'] . '&state=short', $admin['user_id'], $csrf)), 'a malformed state is refused');

T::group('Decisions');
$resetRate();
$d = $attempt();
$v = connect_qc_review_open($d['query'], $admin['user_id'], $csrf);
T::eq('invalid_request', qc_code_of(fn() => connect_qc_review_decide($v['review_id'], $tech['user_id'], $csrf, true, ['198.51.100.20/32'], 'x')), 'another account cannot decide the review');
T::eq('invalid_request', qc_code_of(fn() => connect_qc_review_decide($v['review_id'], $admin['user_id'], bin2hex(random_bytes(32)), true, ['198.51.100.20/32'], 'x')), 'nor the same account in another session');
$deny = connect_qc_review_decide($v['review_id'], $admin['user_id'], $csrf, false, [], 'tester');
T::eq($d['claims']['redirect_uri'] . '?error=access_denied&state=' . $d['state'], $deny, 'deny redirects with error=access_denied and the state');
$k = $attempt();
$v = connect_qc_review_open($k['query'], $admin['user_id'], $csrf);
connect_set_setting('connect_kill_switch', '1');
T::ok(str_contains(connect_qc_review_decide($v['review_id'], $admin['user_id'], $csrf, true, ['198.51.100.20/32'], 'tester'), '?error=kill_switch&'), 'kill switch: the approval is refused back to the initiator');
connect_set_setting('connect_kill_switch', '0');
[$st] = $dispatch('POST', '/connect/v1/qc/exchange', [], '{}');
T::eq(403, $st, 'an exchange without a code is a source refusal');
$dup = $attempt(['id' => $A['id']]);   // the initiator is already connected (the approved connection above)
$v = connect_qc_review_open($dup['query'], $admin['user_id'], $csrf);
T::ok($v['blockers'] !== [], 'an already connected installation id is flagged on the review');
T::ok(str_contains(connect_qc_review_decide($v['review_id'], $admin['user_id'], $csrf, true, ['198.51.100.20/32'], 'tester'), '?error=access_denied&'),
    'and its approval is refused (no second-administrator workflow here)');

// connect_rate_limit counts fixed Unix minutes. Build invitations before
// timing the database calls. If the minute changes mid-batch, repeat once
// with fresh invitations, never retry a failure within a single minute.
for ($batch = 0; $batch < 2; $batch++) {
    $invitations = [];
    for ($i = 0; $i < 11; $i++) {
        $invitations[] = $attempt();
    }
    $resetRate();
    $slot = intdiv(time(), 60);
    $codes = [];
    foreach ($invitations as $invitation) {
        $codes[] = $open($invitation);
    }
    T::eq(array_fill(0, 10, 'valid'), array_slice($codes, 0, 10), 'the first ten reviews are accepted');
    if (intdiv(time(), 60) === $slot || end($codes) !== 'valid') {
        break;
    }
}
T::eq('rate_limited', end($codes), 'reviews are rate limited per administrator (counted in the database)');

// ---------------------------------------------------------------------------------------------------
// The vectors run on their own past clock. The real-time purge of a store without a clock (the rate limiter) would
// delete their replay records 1 time in 200, so a replay passed now and then: no real-time purge while they run.
ConnectDbReplayStore::$purgeOneIn = 0;
T::group('Published vectors through OPNManager\'s handlers');
$vi = json_decode((string)file_get_contents(TEST_ROOT . '/tests/fixtures/agit8or-connect-qc/qc-invitation.json'), true);
$vx = json_decode((string)file_get_contents(TEST_ROOT . '/tests/fixtures/agit8or-connect-qc/qc-exchange.json'), true);
$vt = json_decode((string)file_get_contents(TEST_ROOT . '/tests/fixtures/agit8or-connect-qc/qc-transcript.json'), true);
$setIdentity = function (string $origin, string $installation) {
    connect_set_setting('connect_public_base_url', $origin);
    connect_set_setting('connect_installation_id', $installation);
};
$n = 0;
foreach ($vi['cases'] as $case) {
    db()->exec('DELETE FROM connect_replay');
    db()->exec('DELETE FROM connect_qc_reviews');
    $setIdentity($case['responder_origin'] ?? $vi['responder_origin'], $vi['responder_installation']);
    $q = 'invitation=' . $case['jws'] . '&state=' . $vi['state'];
    $got = qc_code_of(fn() => connect_qc_review_open($q, $admin['user_id'], $csrf, (int)$case['at']));
    if (!empty($case['replay_twice'])) {
        $got = qc_code_of(fn() => connect_qc_review_open($q, $admin['user_id'], bin2hex(random_bytes(32)), (int)$case['at']));
    }
    $n += (int)($got === $case['expect']);
    if ($got !== $case['expect']) {
        T::eq($case['expect'], $got, "invitation vector {$case['name']}");
    }
}
T::eq(count($vi['cases']), $n, "every qc-invitation.json verification case gives the expected code at qc_authorize ({$n})");

$invClaims = $vx['invitation_jws'] ? Jws::unverifiedPayload($vx['invitation_jws']) : [];
$invJwk = Jws::unverifiedHeader($vx['invitation_jws'])['jwk'];
$grantFor = function (int $codeExpiresAt) use ($vx, $invClaims, $invJwk): int {
    foreach (['connect_replay', 'connect_pairing', 'connect_qc_source_rules', 'connect_keys', 'connect_connections'] as $t) {
        db()->exec("DELETE FROM {$t}");
    }
    db()->prepare('INSERT INTO connect_connections (uuid, role, flow, state, created_by) VALUES (?, "responder", "qc-bootstrap/1", "pending_pairing", "vectors")')
        ->execute([$vx['accept']['connection_id']]);
    $id = (int)db()->lastInsertId();
    connect_new_local_key($id);
    connect_qc_create_grant($id, $vx['invitation_jws'], $invJwk, $vx['accept']['jws'], $vx['code_sha256'], $codeExpiresAt,
        QC::egressNets($invClaims['egress']), $codeExpiresAt - QC::CODE_TTL + QC::TEMPORARY_RULE_TTL, 'vectors');
    return $id;
};
// At a host, the source layer runs before verify_exchange (§5.6): a code it does not know (an unknown code, a v1
// pairing request without one) is answered source_not_authorised, the code verify_exchange would give is never reached.
$hostLayer = ['unknown_code' => 'source_not_authorised', 'v1_pairing_request_presented' => 'source_not_authorised'];
$lastOk = null;
$run = function (array $step) use (&$lastOk): string {
    return qc_code_of(function () use ($step, &$lastOk) {
        $lastOk = connect_qc_handle_exchange(['method' => 'POST', 'path' => '/connect/v1/qc/exchange', 'ip' => '203.0.113.10',
            'body' => json_encode(['exchange' => $step['jws']]), 'headers' => $step['dpop'] !== '' ? ['dpop' => $step['dpop']] : []], (int)$step['at']);
    });
};
$n = 0;
foreach ($vx['exchange_cases'] as $case) {
    $setIdentity(QC::originOf($vx['exchange_url']), $case['responder_installation'] ?? $vx['responder_installation']);
    $connId = $grantFor((int)($case['code_expires_at'] ?? $vx['code_expires_at']));
    if (isset($case['sequence'])) {
        $got = array_map($run, $case['sequence']);
        $want = $case['expect'];
    } else {
        $got = $run($case);
        if (!empty($case['replay_twice'])) {
            $got = $run($case);
        }
        $want = $hostLayer[$case['name']] ?? $case['expect'];
    }
    $n += (int)($got === $want);
    if ($got !== $want) {
        T::eq($want, $got, "exchange vector {$case['name']}");
    }
    if ($case['name'] === 'valid') {
        $vc = connect_connection($connId);
        T::eq($vt['sas'], $vc['sas'], 'the vector exchange yields the published SAS (qc-transcript.json)');
        T::eq($vt['transcript_hash'], $vc['transcript_hash'], 'and the published transcript hash');
        [$vack] = Pairing::verifyAck($lastOk[2]['ack'], $invClaims['iss'], $vx['responder_installation'], $vx['exchange']['claims']['jti'], (int)$case['at']);
        T::eq($vx['accept']['connection_id'], $vack['connection_id'], 'the ack names the accept connection id');
    }
}
T::eq(count($vx['exchange_cases']), $n, "every qc-exchange.json exchange case gives the expected code at qc_exchange ({$n})");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Replay store on the protocol clock (purge every time)');
// The store judged "expired" and purged on real time while the vectors run on their own (past) clock, so the 1-in-200
// purge deleted the record it had just written and a replayed DPoP proof or invitation passed. With the protocol's
// clock passed in, a purge on every add keeps every record that is live on that clock.
ConnectDbReplayStore::$purgeOneIn = 1;
db()->exec('DELETE FROM connect_replay');
$pastNow = 1767225641;   // the vectors' clock (January 2026), long before the real time this test runs at
$store = new ConnectDbReplayStore($pastNow);
T::ok($store->add('qc-test', 'jti-1', $pastNow + 60), 'a new key is recorded');
T::ok(!(new ConnectDbReplayStore($pastNow))->add('qc-test', 'jti-1', $pastNow + 60), 'the same key again is a replay, even with a purge on every add');
T::ok((new ConnectDbReplayStore($pastNow + 120))->add('qc-test', 'jti-1', $pastNow + 180), 'once expired on the protocol clock, the key may be used again');
T::ok(!(new ConnectDbReplayStore())->add('qc-test-real', 'k', time() + 60) === false, 'without a clock the store uses real time');
T::ok(!(new ConnectDbReplayStore())->add('qc-test-real', 'k', time() + 60), 'and detects a real-time replay');
ConnectDbReplayStore::$purgeOneIn = 200;
db()->exec('DELETE FROM connect_replay');

exit(T::summary());
