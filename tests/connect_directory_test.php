<?php
/**
 * Agit8or Connect customer-directory/1 in OPNManager (3.138.0), against simulated ClientSt0r hubs built from the same
 * PHP SDK. Covers: the regenerated host kit (ClientSt0r as the only allowed peer), discovery, the export endpoint
 * (explicit selection, negotiated extension, live customers:discover, revocation, loops), importing into an
 * installation with no matching customers, importing and linking existing customers, identical names belonging to
 * different companies, repeated and concurrent imports, rename conflicts and name authority, revoked connections,
 * multiple hub installations, database rollback, offline recovery and scheduled previews, and that importing never
 * creates a tenant grant.
 *
 * Simulated hubs only: no real ClientSt0r was contacted. Live interoperability is a separate validation.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/connect_directory_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/connect/server.php';
require_once TEST_ROOT . '/inc/connect/directory.php';

use Agit8or\Connect\{Bytes, ConnectError, Directory, Json, Keys, MemoryReplayStore, Tokens};

if (opnmgr_master_key() === null) {
    putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
}

$tables = ['connect_connections', 'connect_keys', 'connect_tenant_grants', 'connect_replay', 'connect_pairing', 'connect_inbound_events',
           'connect_subject_revisions', 'connect_mapping_history', 'connect_directory_links', 'connect_directory_exports', 'connect_directory_runs'];
$prefix = '__dir_' . bin2hex(random_bytes(3)) . '_';
$cleanup = function () use ($tables, $prefix) {
    foreach ($tables as $t) {
        db()->exec("DELETE FROM {$t}");
    }
    db()->prepare('DELETE FROM customers WHERE name LIKE ?')->execute([$prefix . '%']);
    db()->exec("DELETE FROM settings WHERE name LIKE 'connect\\_%'");
    db()->exec("INSERT INTO settings (name, value) VALUES ('connect_enabled','1'),('connect_kill_switch','0'),('connect_public_base_url','https://opnmgr.example.test')");
    db()->exec('DROP TRIGGER IF EXISTS test_dir_boom');
};
$cleanup();
register_shutdown_function($cleanup);
$P = fn(string $s) => $prefix . $s;
$req = fn(string $m, string $path, array $headers = [], string $body = '') =>
    connect_dispatch(['method' => $m, 'path' => $path, 'headers' => array_change_key_case($headers, CASE_LOWER), 'body' => $body, 'ip' => '203.0.113.9']);
$code = function (callable $fn): string {
    try {
        $fn();
        return 'ok';
    } catch (ConnectError $e) {
        return $e->errorCode;
    }
};
$customerId = function (string $name): ?int {
    $s = db()->prepare('SELECT id FROM customers WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (int)$v;
};
$countCustomers = fn() => (int)db()->query("SELECT COUNT(*) FROM customers WHERE name LIKE " . db()->quote($prefix . '%'))->fetchColumn();

// ---------------------------------------------------------------------------------------------------
// Simulated hubs: per origin, the hub's identity, its token issuer, what it offers us and whether it is up.
$HUBS = [];
/** Create a hub and an active connection to it, as pairing would have left it. */
$makeHub = function (string $host, array $opts = []) use (&$HUBS): array {
    $origin = "https://{$host}";
    $hub = ['installation' => Bytes::uuid4(), 'origin' => $origin, 'peer_conn' => Bytes::uuid4(), 'issuer' => Keys::generate(),
            'key' => Keys::generate(), 'directory' => [], 'grant_discover' => true, 'offline' => false, 'replay' => new MemoryReplayStore(),
            'raw' => null];
    $uuid = Bytes::uuid4();
    $endpoints = ['token' => "{$origin}/connect/v1/token", 'api_base' => "{$origin}/connect/v1", 'events' => "{$origin}/connect/v1/events"];
    db()->prepare('INSERT INTO connect_connections (uuid, peer_connection_id, role, flow, state, peer_app_type, peer_display_name, peer_installation_id,
                       peer_origin, peer_discovery_url, peer_endpoints, negotiated_extensions, local_scopes_granted, peer_requested_scopes, scopes_requested)
                   VALUES (?, ?, "initiator", "code", "active", ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        ->execute([$uuid, $hub['peer_conn'], $opts['app'] ?? 'clientst0r', $opts['name'] ?? 'ClientSt0r', $hub['installation'], $origin,
                   "{$origin}/.well-known/agit8or-connect", json_encode($endpoints),
                   json_encode($opts['negotiated'] ?? ['opnmgr-clientst0r' => 1, 'customer-directory' => 1]),
                   $opts['local_scopes'] ?? 'customers:discover', 'events:publish customers:discover', 'connection:read events:publish customers:discover']);
    $id = (int)db()->lastInsertId();
    $hub['opn_key'] = connect_new_local_key($id)->publicKey();
    connect_store_peer_key($id, Keys::publicJwk($hub['key']));
    $hub['id'] = $id;
    $HUBS[$host] = $hub;
    return $hub;
};
$GLOBALS['CONNECT_TEST_TRANSPORT'] = function (string $method, string $url, array $headers, ?string $body) use (&$HUBS) {
    $host = (string)parse_url($url, PHP_URL_HOST);
    $path = (string)parse_url($url, PHP_URL_PATH);
    $json = fn(int $s, array $b) => ['status' => $s, 'body' => json_encode($b), 'headers' => []];
    if ($host === 'rem0te.example.test' && $path === '/.well-known/agit8or-connect') {
        return $json(200, ['protocol' => 'agit8or-connect', 'versions' => ['1'], 'app' => ['type' => 'rem0te', 'version' => '1', 'display_name' => 'rem0te',
            'installation_id' => Bytes::uuid4()], 'capabilities' => [], 'endpoints' => array_map(fn($e) => "https://rem0te.example.test/connect/v1/{$e}",
            ['pairing' => 'pairing/requests', 'pairing_status' => 'pairing/requests/{request_id}/status', 'token' => 'token', 'events' => 'events', 'health' => 'health'])]);
    }
    if (!isset($HUBS[$host])) {
        return $json(404, ['error' => ['code' => 'not_found']]);
    }
    $hub = &$HUBS[$host];
    if ($hub['offline']) {
        return ['status' => 0, 'body' => '', 'headers' => [], 'error' => 'connection refused'];
    }
    $h = [];
    foreach ($headers as $line) {
        [$k, $v] = array_map('trim', explode(':', $line, 2)) + [1 => ''];
        $h[$k] = $v;
    }
    try {
        if ($path === '/connect/v1/token') {
            parse_str((string)$body, $form);
            $tokenUrl = "{$hub['origin']}/connect/v1/token";
            Tokens::verifyClientAssertion($form['client_assertion'], [Keys::thumbprint($hub['opn_key']) => $hub['opn_key']], $hub['peer_conn'], $tokenUrl, $hub['replay']);
            [$jkt] = Tokens::verifyDpopProof($h['DPoP'], 'POST', $tokenUrl, $hub['replay'], null, null, null, [Keys::thumbprint($hub['opn_key'])]);
            $scopes = $hub['grant_discover'] ? ['events:publish', 'customers:discover'] : ['events:publish'];
            [$t] = Tokens::issueAccessToken($hub['issuer'], $hub['installation'], $hub['peer_conn'], $scopes, $jkt);
            return $json(200, ['access_token' => $t, 'token_type' => 'DPoP', 'expires_in' => 300, 'scope' => implode(' ', $scopes)]);
        }
        if ($path === '/connect/v1/customer-directory' && $method === 'GET') {
            [$claims] = Tokens::authenticateResourceRequest($h['Authorization'], $h['DPoP'], 'GET', $url, $hub['installation'],
                fn() => [Keys::thumbprint($hub['issuer']) => $hub['issuer']->publicKey()], $hub['replay']);
            if ($hub['raw'] !== null) {
                return $json(200, $hub['raw']);
            }
            return $json(200, Directory::directory(['customer-directory' => 1], $claims['scopes'], $hub['directory']));
        }
        return $json(404, ['error' => ['code' => 'not_found']]);
    } catch (ConnectError $e) {
        return $json($e->status, $e->asArray());
    }
};
$fresh = fn(array $hub) => connect_connection($hub['id']);
$preview = fn(array $hub) => connect_directory_preview(connect_connection($hub['id']), 'preview', 'tester');
$rowFor = function (array $p, string $remoteId): ?array {
    foreach ($p['rows'] as $r) {
        if ($r['id'] === $remoteId) {
            return $r;
        }
    }
    return null;
};
$apply = fn(array $hub, array $decisions) => connect_directory_apply($hub['id'], $decisions, 'tester');

// ---------------------------------------------------------------------------------------------------
T::group('Host kit: ClientSt0r is the hub');
$kit = connect_host_kit();
T::eq(['clientst0r'], connect_allowed_peers(), 'the regenerated opnmgr kit allows only ClientSt0r');
T::eq('spoke', $kit['role'] ?? null, 'OPNManager is a spoke');
T::eq([1], $kit['candidate_extensions']['customer-directory'] ?? null, 'the kit offers customer-directory/1');
T::eq(json_decode((string)file_get_contents(TEST_ROOT . '/lib/agit8or-connect/PIN.json'), true)['catalog_version'] ?? null, '0.5.0', 'catalog 0.5.0 vendored');
T::eq([], array_filter((array)($kit['msp_resources'] ?? null), fn($r) => $r['enabled'] !== false || $r['fields'] !== [] || $r['shared_ids'] !== []),
    'the kit shares no msp-* records');
T::eq('access_denied', $code(fn() => connect_initiate('https://rem0te.example.test', \Agit8or\Connect\Pairing::generateCode(), [], 'tester')),
    'pairing directly with rem0te is refused (no spoke-to-spoke connections)');
[$st, , $doc] = $req('GET', '/.well-known/agit8or-connect');
T::eq(1, $doc['extensions']['customer-directory'] ?? null, 'discovery advertises customer-directory/1');
T::eq([], preg_grep('/^msp-/', array_keys((array)$doc['extensions'])), 'the msp-* extensions the kit lists are not advertised: OPNManager does not implement them');
T::ok(str_ends_with((string)($doc['endpoints']['customer_directory'] ?? ''), '/connect/v1/customer-directory'), 'and its endpoint under api_base');
$caps = array_column((array)$doc['capabilities'], null, 'scope');
T::eq('read', $caps['customers:discover']['risk'] ?? null, 'customers:discover is a read capability');

// ---------------------------------------------------------------------------------------------------
T::group('Export: only what an administrator offered, only with the negotiated scope');
$hubA = $makeHub('hub-a.example.test');
$tokenFor = function (array $hub) use ($req) {
    $tokenUrl = 'https://opnmgr.example.test/connect/v1/token';
    $form = http_build_query(['grant_type' => 'client_credentials', 'client_assertion_type' => Tokens::CLIENT_ASSERTION_TYPE,
        'client_assertion' => Tokens::buildClientAssertion($hub['key'], connect_connection($hub['id'])['uuid'], $tokenUrl)]);
    [$st, , $tok] = $req('POST', '/connect/v1/token', ['DPoP' => Tokens::buildDpopProof($hub['key'], 'POST', $tokenUrl)], $form);
    return $st === 200 ? $tok['access_token'] : null;
};
$hubReads = function (array $hub) use ($req, $tokenFor) {
    $t = $tokenFor($hub);
    $u = 'https://opnmgr.example.test/connect/v1/customer-directory';
    return $req('GET', '/connect/v1/customer-directory', ['Authorization' => "DPoP {$t}", 'DPoP' => Tokens::buildDpopProof($hub['key'], 'GET', $u, accessToken: $t)]);
};
db()->prepare('INSERT INTO customers (name, email, notes, phone) VALUES (?, "secret@example.test", "private note", "555"), (?, NULL, NULL, NULL), (?, NULL, NULL, NULL)')
    ->execute([$P('Local One'), $P('Local Two'), $P("Ctl\x07Name")]);
[$l1, $l2, $l3] = [$customerId($P('Local One')), $customerId($P('Local Two')), $customerId($P("Ctl\x07Name"))];
[$st, $hdr, $body] = $hubReads($hubA);
T::eq([200, []], [$st, $body['customers'] ?? null], 'nothing is offered by default (empty selection)');
T::eq('no-store', $hdr['Cache-Control'] ?? null, 'Cache-Control: no-store');
T::eq(2, connect_directory_set_exports($hubA['id'], [$l1, $l3], 'tester'), 'an administrator offers two customers');
[$st, , $body] = $hubReads($hubA);
T::eq([['id' => "cust-{$l1}", 'label' => $P('Local One')], ['id' => "cust-{$l3}", 'label' => $P('Ctl Name')]], $body['customers'] ?? null,
    'only those two, identifier and name only (control characters removed)');
T::ok(!str_contains(json_encode($body), 'secret@example.test') && !str_contains(json_encode($body), 'private note'), 'no contacts or notes are exchanged');
T::eq('invalid_request', $code(fn() => connect_directory_set_exports($hubA['id'], range(1, 501), 'tester')), 'a selection of more than 500 is refused');
connect_update($hubA['id'], ['local_scopes_granted' => '']);
[$st, , $body] = $hubReads($hubA);
T::ok($st === 401 || $st === 403, 'without our customers:discover grant the hub cannot read it (' . $st . ')');
connect_update($hubA['id'], ['local_scopes_granted' => 'customers:discover', 'negotiated_extensions' => '{"opnmgr-clientst0r":1}']);
[$st, , $body] = $hubReads($hubA);
T::eq([403, 'insufficient_scope'], [$st, $body['error']['code'] ?? null], 'without the negotiated extension: 403');
connect_update($hubA['id'], ['negotiated_extensions' => '{"opnmgr-clientst0r":1,"customer-directory":1}']);

// ---------------------------------------------------------------------------------------------------
T::group('Import into an installation with none of these customers');
$hubA_rows = [['id' => 'org-1', 'label' => $P('Alpha Ltd')], ['id' => 'org-2', 'label' => $P('Bravo GmbH')], ['id' => 'org-3', 'label' => $P('Charlie')]];
$HUBS['hub-a.example.test']['directory'] = $hubA_rows;
$before = $countCustomers();
$p = $preview($hubA);
T::eq(['new', 'new', 'new'], array_column($p['rows'], 'action'), 'three new companies, all unlinked');
T::eq([[], [], []], array_column($p['rows'], 'matches'), 'no local match is claimed');
T::eq($before, $countCustomers(), 'a preview changes nothing');
$r = $apply($hubA, array_map(fn($row) => ['review' => $row['review'], 'action' => 'create'], $p['rows']));
T::eq(['applied' => 3, 'skipped' => 0, 'conflict' => 0], $r['counts'], 'three created');
T::eq($before + 3, $countCustomers(), 'three customers exist');
$p = $preview($hubA);
T::eq(['unchanged', 'unchanged', 'unchanged'], array_column($p['rows'], 'action'), 'next preview: linked and unchanged');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM connect_tenant_grants')->fetchColumn(), 'importing created no tenant grant (no operational access)');
$alpha = $customerId($P('Alpha Ltd'));
T::eq('invalid_request', $code(fn() => connect_directory_set_exports($hubA['id'], [$alpha], 'tester')),
    'a company imported from the hub cannot be offered back to it (no loop)');

T::group('Repeated imports never duplicate');
$old = $p['rows'][0];
$r = $apply($hubA, [['review' => $old['review'], 'action' => 'create']]);
T::eq('conflict', $r['results'][0]['outcome'], 'creating an already linked company again is refused');
T::eq($before + 3, $countCustomers(), 'still three customers');

// ---------------------------------------------------------------------------------------------------
T::group('Existing customers: link, never merge by name');
db()->prepare('INSERT INTO customers (name) VALUES (?), (?)')->execute([$P('Delta Inc'), $P('Twin Co')]);
$delta = $customerId($P('Delta Inc'));
$twin = $customerId($P('Twin Co'));
$HUBS['hub-a.example.test']['directory'] = array_merge($hubA_rows, [['id' => 'org-4', 'label' => $P('Delta Inc')],
    ['id' => 'org-5', 'label' => $P('Twin Co')], ['id' => 'org-6', 'label' => $P('Twin Co')]]);
$p = $preview($hubA);
$r4 = $rowFor($p, 'org-4');
T::eq('new', $r4['action'], 'an existing local company with the same name is still unlinked');
T::eq([[$delta, 'exact']], array_map(fn($m) => [$m['customer_id'], $m['confidence']], $r4['matches']), 'and offered as a possible match only');
$before = $countCustomers();
$r = $apply($hubA, [['review' => $r4['review'], 'action' => 'link', 'local_id' => (string)$delta]]);
T::eq('applied', $r['results'][0]['outcome'], 'linked to the existing company');
T::eq($before, $countCustomers(), 'no new company');
T::eq('link', db()->query("SELECT origin FROM connect_directory_links WHERE customer_id = {$delta}")->fetchColumn(), 'recorded as a link');

T::group('Identical names belonging to different companies');
$p = $preview($hubA);
[$t5, $t6] = [$rowFor($p, 'org-5'), $rowFor($p, 'org-6')];
T::ok($t5['matches'] && $t6['matches'], 'both hub companies named Twin Co show the local Twin Co as a possible match');
$r = $apply($hubA, [['review' => $t5['review'], 'action' => 'link', 'local_id' => (string)$twin], ['review' => $t6['review'], 'action' => 'create']]);
T::eq(['applied', 'conflict'], array_column($r['results'], 'outcome'), 'the first is linked; creating the second under the same name is refused');
T::ok(str_contains($r['results'][1]['message'], 'never merged'), 'with a reason: companies are never merged by name');
$p = $preview($hubA);
$t6 = $rowFor($p, 'org-6');
$r = $apply($hubA, [['review' => $t6['review'], 'action' => 'link', 'local_id' => (string)$twin]]);
T::eq('conflict', $r['results'][0]['outcome'], 'nor can the second be linked to the same local company on this connection');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM connect_directory_links WHERE customer_id = {$twin}")->fetchColumn(), 'one link for Twin Co');
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$P('Twin Co (Leeds)')]);
$twin2 = $customerId($P('Twin Co (Leeds)'));
$r = $apply($hubA, [['review' => $t6['review'], 'action' => 'link', 'local_id' => (string)$twin2]]);
T::eq('applied', $r['results'][0]['outcome'], 'the second Twin Co is linked to a different local company by the administrator');

// ---------------------------------------------------------------------------------------------------
T::group('Concurrent imports');
$HUBS['hub-a.example.test']['directory'][] = ['id' => 'org-7', 'label' => $P('Echo')];
$p1 = $preview($hubA);
$p2 = $preview($hubA);   // a second administrator's preview of the same state
$e1 = $rowFor($p1, 'org-7');
$e2 = $rowFor($p2, 'org-7');
T::eq($e1['review'], $e2['review'], 'two administrators see the same review digest');
$a = $apply($hubA, [['review' => $e1['review'], 'action' => 'create']]);
$b = $apply($hubA, [['review' => $e2['review'], 'action' => 'create']]);
T::eq(['applied', 'conflict'], [$a['results'][0]['outcome'], $b['results'][0]['outcome']], 'the second commit of the same decision is refused');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM customers WHERE name = " . db()->quote($P('Echo')))->fetchColumn(), 'one Echo');
$other = new PDO(sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', DB_HOST, DB_NAME), DB_USER, DB_PASS, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$other->query("SELECT GET_LOCK('opnmgr_connect_directory_{$hubA['id']}', 0)");
T::eq('conflict', $code(fn() => $apply($hubA, [])), 'while another import on the connection runs, a second waits and then refuses');
$other->query("SELECT RELEASE_LOCK('opnmgr_connect_directory_{$hubA['id']}')");

// ---------------------------------------------------------------------------------------------------
T::group('Rename conflicts and name authority');
$bravo = $customerId($P('Bravo GmbH'));
$HUBS['hub-a.example.test']['directory'][1]['label'] = $P('Bravo GmbH & Co');
$p = $preview($hubA);
$b2 = $rowFor($p, 'org-2');
T::eq('rename', $b2['action'], 'a hub rename is proposed, not applied');
T::eq($P('Bravo GmbH'), db()->query("SELECT name FROM customers WHERE id = {$bravo}")->fetchColumn(), 'the preview left the name alone');
$r = $apply($hubA, [['review' => $b2['review'], 'action' => 'rename']]);
T::eq('applied', $r['results'][0]['outcome'], 'approved rename');
T::eq($P('Bravo GmbH & Co'), db()->query("SELECT name FROM customers WHERE id = {$bravo}")->fetchColumn(), 'renamed');
db()->prepare('UPDATE customers SET name = ? WHERE id = ?')->execute([$P('Bravo Local'), $bravo]);
$HUBS['hub-a.example.test']['directory'][1]['label'] = $P('Bravo Group');
$p = $preview($hubA);
$b2 = $rowFor($p, 'org-2');
T::eq('conflict', $b2['action'], 'renamed on both sides since the last sync: a conflict');
T::eq('conflict', $apply($hubA, [['review' => $b2['review'], 'action' => 'rename']])['results'][0]['outcome'], 'a conflict cannot be approved as a plain rename');
$r = $apply($hubA, [['review' => $b2['review'], 'action' => 'keep_local']]);
T::eq('applied', $r['results'][0]['outcome'], 'resolved: keep the local name');
T::eq('local', db()->query("SELECT authority FROM connect_directory_links WHERE customer_id = {$bravo}")->fetchColumn(), 'OPNManager is now the name authority for it');
$p = $preview($hubA);
T::eq('local_authority', $rowFor($p, 'org-2')['effective'], 'later hub renames are shown, not proposed');
T::eq(1, connect_directory_set_exports($hubA['id'], [$bravo], 'tester'), 'a locally authoritative customer may be offered back (reverse synchronisation)');
$charlie = $customerId($P('Charlie'));
db()->prepare('UPDATE customers SET name = ? WHERE id = ?')->execute([$P('Charlie Here'), $charlie]);
$HUBS['hub-a.example.test']['directory'][2]['label'] = $P('Charlie There');
$c3 = $rowFor($preview($hubA), 'org-3');
$r = $apply($hubA, [['review' => $c3['review'], 'action' => 'use_remote']]);
T::eq($P('Charlie There'), db()->query("SELECT name FROM customers WHERE id = {$charlie}")->fetchColumn(), 'resolved: take the hub name');
connect_directory_set_authority($hubA['id'], (int)db()->query("SELECT id FROM connect_directory_links WHERE customer_id = {$bravo}")->fetchColumn(), 'hub', 'tester');
T::eq([], connect_directory_exports($hubA['id']), 'back to hub authority: withdrawn from the export selection');

// ---------------------------------------------------------------------------------------------------
T::group('Deletions are never propagated');
$HUBS['hub-a.example.test']['directory'] = array_values(array_filter($HUBS['hub-a.example.test']['directory'], fn($r) => $r['id'] !== 'org-3'));
$p = $preview($hubA);
T::eq(1, $p['counts']['missing'], 'a company the hub stopped offering is reported as missing');
T::ok($customerId($P('Charlie There')) !== null, 'and kept here');

// ---------------------------------------------------------------------------------------------------
T::group('Unapproved visibility and contract limits');
$HUBS['hub-a.example.test']['grant_discover'] = false;
T::eq('insufficient_scope', $code(fn() => $preview($hubA)), 'the hub did not grant customers:discover: no preview');
$HUBS['hub-a.example.test']['grant_discover'] = true;
$HUBS['hub-a.example.test']['raw'] = ['customers' => array_map(fn($i) => ['id' => "big-{$i}", 'label' => "Big {$i}"], range(1, 501))];
T::eq('invalid_request', $code(fn() => $preview($hubA)), 'more than 500 rows is refused, never truncated');
$HUBS['hub-a.example.test']['raw'] = ['customers' => [['id' => 'x', 'label' => 'Bad', 'email' => 'a@b.test', 'password' => 'p']]];
$p = $preview($hubA);
T::eq(['id', 'label', 'local_id', 'key', 'action', 'review'], array_slice(array_keys($p['rows'][0]), 0, 6), 'unsupported fields from the hub are dropped');
$HUBS['hub-a.example.test']['raw'] = null;

// ---------------------------------------------------------------------------------------------------
T::group('Multiple hub installations');
$hubB = $makeHub('hub-b.example.test', ['name' => 'ClientSt0r B']);
$HUBS['hub-b.example.test']['directory'] = [['id' => 'org-1', 'label' => $P('Alpha Ltd')]];
$pb = $preview($hubB);
T::eq('new', $pb['rows'][0]['action'], 'the same remote id on another hub is a different, unlinked company');
T::ok($pb['rows'][0]['key'] !== $rowFor($preview($hubA), 'org-1')['key'], 'link keys differ per installation and connection');
$r = $apply($hubB, [['review' => $pb['rows'][0]['review'], 'action' => 'link', 'local_id' => (string)$alpha]]);
T::eq('applied', $r['results'][0]['outcome'], 'it can be linked to the same local company on its own connection');
T::eq(2, (int)db()->query("SELECT COUNT(*) FROM connect_directory_links WHERE customer_id = {$alpha}")->fetchColumn(), 'one link per connection');

// ---------------------------------------------------------------------------------------------------
T::group('Database rollback');
db()->exec("CREATE TRIGGER test_dir_boom BEFORE INSERT ON connect_directory_links FOR EACH ROW
            BEGIN IF NEW.remote_id = 'boom' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'boom'; END IF; END");
$HUBS['hub-b.example.test']['directory'][] = ['id' => 'boom', 'label' => $P('Foxtrot')];
$fx = $rowFor($preview($hubB), 'boom');
$threw = false;
try {
    $apply($hubB, [['review' => $fx['review'], 'action' => 'create']]);
} catch (Throwable $e) {
    $threw = true;
}
T::ok($threw, 'a failure while writing the link surfaces');
T::eq(null, $customerId($P('Foxtrot')), 'and the company created in the same transaction was rolled back');
db()->exec('DROP TRIGGER IF EXISTS test_dir_boom');
$r = $apply($hubB, [['review' => $fx['review'], 'action' => 'create']]);
T::eq('applied', $r['results'][0]['outcome'], 'retried after the fault: applied once');

// ---------------------------------------------------------------------------------------------------
T::group('Revoked or suspended connections pause');
connect_update($hubB['id'], ['state' => 'suspended']);
T::eq('connection_inactive', $code(fn() => $preview($hubB)), 'suspended: no preview');
T::eq('connection_inactive', $code(fn() => $apply($hubB, [])), 'and no import');
connect_update($hubA['id'], ['state' => 'revoked']);
[$st] = $hubReads($hubA);
T::ok($st === 401 || $st === 403, "a revoked hub can no longer read our directory ({$st})");
T::ok($customerId($P('Alpha Ltd')) !== null && (int)db()->query("SELECT COUNT(*) FROM connect_directory_links WHERE connection_id = {$hubA['id']}")->fetchColumn() > 0,
    'links and customers are kept');
connect_update($hubA['id'], ['state' => 'active']);
connect_update($hubB['id'], ['state' => 'active']);

// ---------------------------------------------------------------------------------------------------
T::group('Offline recovery and scheduled previews');
$customersBefore = $countCustomers();
$HUBS['hub-a.example.test']['directory'][] = ['id' => 'org-9', 'label' => $P('Golf')];
connect_directory_set_schedule($hubA['id'], 'daily', 'tester');
connect_update($hubA['id'], ['directory_last_preview_at' => null]);
connect_update($hubB['id'], ['directory_schedule' => 'off']);
$HUBS['hub-a.example.test']['offline'] = true;
$out = connect_directory_scheduled();
T::ok(str_starts_with($out[$hubA['id']] ?? '', 'error'), 'hub offline: the scheduled preview records an error');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM connect_directory_runs WHERE connection_id = {$hubA['id']} AND kind = 'scheduled' AND error IS NOT NULL")->fetchColumn(), 'in the run history');
T::eq([], connect_directory_scheduled(), 'not retried before it is due again');
$HUBS['hub-a.example.test']['offline'] = false;
$out = connect_directory_scheduled(time() + 86400);
T::ok(str_starts_with($out[$hubA['id']] ?? '', 'ok'), 'back online: the next due run succeeds');
$counts = json_decode((string)db()->query("SELECT counts FROM connect_directory_runs WHERE connection_id = {$hubA['id']} AND kind = 'scheduled' ORDER BY id DESC LIMIT 1")->fetchColumn(), true);
T::eq(1, $counts['new'] ?? null, 'it counts the new company');
T::eq($customersBefore, $countCustomers(), 'but never imports it');
$runs = (string)json_encode(db()->query('SELECT counts, error FROM connect_directory_runs')->fetchAll(PDO::FETCH_ASSOC));
T::ok(!str_contains($runs, $prefix), 'run history holds counts, never company names');

// ---------------------------------------------------------------------------------------------------
T::group('Existing integrations unchanged');
$hubR = $makeHub('hub-r.example.test', ['app' => 'rem0te', 'name' => 'rem0te']);
T::eq('access_denied', $code(fn() => connect_directory_preview(connect_connection($hubR['id']))), 'a connection to a non-hub application cannot use the directory');
connect_update($hubA['id'], ['local_scopes_granted' => 'events:publish customers:discover']);
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM connect_tenant_grants')->fetchColumn(), 'no tenant grant was created by any import, link or rename');
$hist = db()->query("SELECT action FROM connect_mapping_history WHERE action LIKE 'directory\\_%'")->fetchAll(PDO::FETCH_COLUMN);
T::ok(in_array('directory_create', $hist, true) && in_array('directory_link', $hist, true) && in_array('directory_rename', $hist, true), 'every decision is in the mapping history');

// ---------------------------------------------------------------------------------------------------
T::group('Customer sync page');
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "JBSWY3DPEHPK3PXP")')
    ->execute(['__cdir_' . bin2hex(random_bytes(3))]);
$pu = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->prepare('DELETE FROM users WHERE id = ?')->execute([$pu]));
$HUBS['hub-a.example.test']['directory'][] = ['id' => 'org-10', 'label' => $P('<b>Hotel</b>')];
$pv = $preview($hubA);
$sessionWith = fn(array $extra = []) => array_merge(['user_id' => $pu, 'username' => 'u', 'role' => 'admin', 'session_version' => 0, 'twofa_verified' => true,
    'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('c', 64)], $extra);
$held = ['connect_directory' => [$hubA['id'] => ['uid' => $pu, 'at' => time(), 'rows' => $pv['rows'], 'missing' => $pv['missing'], 'counts' => $pv['counts']]]];
foreach (['import', 'link', 'populate', 'unmapped', 'conflicts', 'ongoing'] as $stepName) {
    $pg = call_endpoint('connect_directory.php', ['method' => 'GET', 'get' => ['id' => $hubA['id'], 'step' => $stepName], 'session' => $sessionWith($held)]);
    T::ok($pg['status'] === 200 && str_contains($pg['body'], 'Customer sync') && !preg_match('/(Warning|Fatal error|Notice): /', $pg['body']), "step {$stepName} renders");
}
$pg = call_endpoint('connect_directory.php', ['method' => 'GET', 'get' => ['id' => $hubA['id'], 'step' => 'import'], 'session' => $sessionWith($held)]);
foreach (['Source application', 'Source customer ID', 'Company name', 'Existing local match', 'Match confidence', 'Proposed action', 'Previous sync'] as $col) {
    T::ok(str_contains($pg['body'], "<th scope=\"col\">{$col}</th>"), "import table shows {$col}");
}
T::ok(str_contains($pg['body'], '&lt;b&gt;Hotel&lt;/b&gt;') && !str_contains($pg['body'], '<b>Hotel</b>'), 'company names are escaped');
T::ok(str_contains($pg['body'], 'data-select-all') && str_contains($pg['body'], '<option value="skip">Skip</option>'), 'select all, and every row starts at Skip');
$idx = array_search('org-10', array_column($pv['rows'], 'id'), true);
$rv = call_endpoint('connect_directory.php', ['method' => 'POST', 'post' => ['csrf' => str_repeat('c', 64), 'id' => $hubA['id'], 'step' => 'import', 'action' => 'review',
    'sel' => [$idx => '1'], 'act' => [$idx => 'create'], 'tgt' => [$idx => '']], 'session' => $sessionWith($held)]);
T::ok(str_contains($rv['body'], 'Preview of changes') && str_contains($rv['body'], 'New customer:') && str_contains($rv['body'], 'Confirm 1 change(s)'), 'Preview changes lists the decision before anything is written');
T::eq(null, $customerId($P('<b>Hotel</b>')), 'and nothing was written yet');
$rv = call_endpoint('connect_directory.php', ['method' => 'POST', 'post' => ['csrf' => str_repeat('c', 64), 'id' => $hubA['id'], 'step' => 'import', 'action' => 'review',
    'sel' => [$idx => '1'], 'act' => [$idx => 'rename']], 'session' => $sessionWith($held)]);
T::ok(str_contains($rv['body'], 'No selected row has an action'), 'an action the row does not offer is ignored');
$ro = call_endpoint('connect_directory.php', ['method' => 'POST', 'post' => ['csrf' => str_repeat('c', 64), 'id' => $hubA['id'], 'action' => 'preview'],
    'session' => $sessionWith(['role' => 'operator'])]);
T::ok(in_array($ro['status'], [302, 403], true) && !str_contains($ro['body'], 'Preview of changes'), 'an operator cannot fetch or apply (connect.map)');

exit(T::summary());
