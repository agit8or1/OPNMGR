<?php
/**
 * Pairing workflow, administrator approvals, peer token client, Test connection, suspend/resume/rotate.
 *
 * Code flow (PROTOCOL.md §5). Either side can start:
 *   - We initiate: the administrator enters the peer's address and the code shown by the peer (connect_initiate),
 *     both administrators compare the SAS, the peer approves, we poll (connect_poll), then our administrator
 *     approves what the peer asked of us and maps customers (connect_approve) -> active.
 *   - The peer initiates: our administrator creates a code (connect_create_invitation); the peer's request
 *     arrives at connect/index.php; our administrator compares the SAS and approves (connect_approve) -> the
 *     peer's next poll receives the signed result.
 * high_risk and admin scopes are never offered (no second-administrator workflow in OPNManager).
 *
 * @since 3.86.0
 */

require_once __DIR__ . '/core.php';
require_once __DIR__ . '/inbound.php';
require_once __DIR__ . '/outbound.php';

use Agit8or\Connect\{Bytes, ConnectError, Json, Jws, Keys, Pairing, Tokens};

const CONNECT_DEFAULT_REQUEST = ['connection:read', 'events:publish', 'customers:discover'];

if (!function_exists('connect_create_invitation')) {
    /** @return array{code:string, expires_at:int, qr:string} the code is shown once and stored only as an HMAC */
    function connect_create_invitation(string $actor): array
    {
        $code = Pairing::generateCode();
        $exp = time() + Pairing::CODE_TTL;
        db()->prepare('INSERT INTO connect_pairing (kind, code_hash, created_by, expires_at) VALUES ("code_invitation", ?, ?, ?)')
            ->execute([Pairing::hashCode($code, connect_pairing_pepper()), $actor, $exp]);
        connect_audit('connect.invitation.created', null, "Pairing code created by {$actor} (valid 10 minutes)");
        return ['code' => $code, 'expires_at' => $exp, 'qr' => Pairing::qrPayload(connect_discovery_url(), $code, connect_installation_id())];
    }

    /**
     * We initiate pairing with the peer at $baseUrl using the code its administrator gave us.
     *
     * @param int[] $offerCustomers our customers to propose (the peer's administrator maps them)
     * @return array{connection_id:int, sas:string, peer:string}
     */
    function connect_initiate(string $baseUrl, string $code, array $offerCustomers, string $actor, bool $privateNetwork = false): array
    {
        Pairing::normalizeCode($code);
        $disc = connect_fetch_discovery($baseUrl, $privateNetwork);
        if ($disc['app']['installation_id'] === connect_installation_id()) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'that address is this installation');
        }
        connect_require_allowed_peer((string)$disc['app']['type']);
        $peerScopes = [];
        foreach ((array)($disc['document']['capabilities'] ?? []) as $cap) {
            if (is_array($cap) && !empty($cap['available']) && in_array($cap['risk'] ?? '', ['read', 'write'], true)) {
                $peerScopes[] = (string)$cap['scope'];
            }
        }
        $requested = array_values(array_intersect(CONNECT_DEFAULT_REQUEST, $peerScopes));
        $tenants = [];
        if ($offerCustomers) {
            $ids = array_values(array_map('intval', $offerCustomers));
            $q = db()->prepare('SELECT id, name FROM customers WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')');
            $q->execute($ids);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $cu) {
                $tenants[] = ['id' => connect_tenant_id((int)$cu['id']), 'label' => mb_substr($cu['name'], 0, 200)];
            }
        }
        $uuid = Bytes::uuid4();
        $negotiated = connect_negotiate($disc['document']);
        db()->prepare('INSERT INTO connect_connections (uuid, role, flow, state, peer_app_type, peer_display_name, peer_app_version, peer_installation_id,
                           peer_origin, peer_discovery_url, peer_endpoints, negotiated_extensions, scopes_requested, private_network, created_by, peer_events)
                       VALUES (?, "initiator", "code", "pending_pairing", ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([$uuid, mb_substr((string)$disc['app']['type'], 0, 40), mb_substr((string)($disc['app']['display_name'] ?? ''), 0, 120),
                       mb_substr((string)($disc['app']['version'] ?? ''), 0, 40), (string)$disc['app']['installation_id'], $disc['origin'], $disc['url'],
                       json_encode($disc['endpoints']), json_encode($negotiated ?: new \stdClass()), implode(' ', $requested), $privateNetwork ? 1 : 0, $actor,
                       json_encode(array_values(array_filter((array)($disc['document']['events'] ?? []), 'is_string')))]);
        $connId = (int)db()->lastInsertId();
        try {
            $key = connect_new_local_key($connId);
            [$req, $claims] = Pairing::buildRequest($key, connect_app(), (string)$disc['app']['installation_id'], $code, $uuid,
                connect_discovery_url(), $requested, $tenants);
            $resp = connect_http('POST', (string)$disc['endpoints']['pairing'], ['Content-Type: application/json'],
                json_encode(['request' => $req]), $privateNetwork);
            $body = Json::members(json_decode($resp['body'], true) ?: []) ?? [];
            if ($resp['status'] !== 202 || !isset($body['ack'], $body['request_id'])) {
                $code = is_string($body['error']['code'] ?? null) ? $body['error']['code'] : ($resp['error'] ?: "HTTP {$resp['status']}");
                throw new ConnectError(is_string($body['error']['code'] ?? null) ? $body['error']['code'] : ConnectError::TRANSPORT,
                    'the other application refused the pairing request: ' . $code, 502);
            }
            [$ack, $peerJwk] = Pairing::verifyAck($body['ack'], connect_installation_id(), (string)$disc['app']['installation_id'], (string)$claims['jti']);
            connect_store_peer_key($connId, $peerJwk);
            $th = Pairing::transcriptHash($req, (string)$claims['jti'], connect_installation_id(), Keys::thumbprint($key),
                (string)$disc['app']['installation_id'], $peerJwk['kid']);
            $sas = Pairing::shortAuthenticationString($th);
            connect_update($connId, ['state' => 'awaiting_peer_approval', 'peer_connection_id' => (string)$ack['connection_id'],
                'request_id' => mb_substr((string)$body['request_id'], 0, 64), 'request_jti' => (string)$claims['jti'], 'transcript_hash' => $th, 'sas' => $sas]);
        } catch (Throwable $e) {
            connect_update($connId, ['state' => 'rejected', 'last_error' => mb_substr($e->getMessage(), 0, 255), 'last_error_at' => date('Y-m-d H:i:s')]);
            connect_wipe_keys($connId);
            throw $e;
        }
        connect_audit('connect.pairing.initiated', $connId, "Pairing with {$disc['app']['display_name']} started by {$actor}",
            ['peer_installation' => $disc['app']['installation_id'], 'sas' => $sas]);
        return ['connection_id' => $connId, 'sas' => $sas, 'peer' => (string)($disc['app']['display_name'] ?? '')];
    }

    /** Extensions both sides support (fixed at pairing): the profile and, informationally, Quick Connect. */
    function connect_negotiate(array $peerDoc): array
    {
        $theirs = \Agit8or\Connect\QuickConnect::normalizeExtensions($peerDoc['extensions'] ?? null);
        $ours = ['qc-bootstrap' => [1], 'qc-source-binding' => [1], CONNECT_PROFILE_EXTENSION => [1], 'customer-directory' => [1]];
        return \Agit8or\Connect\QuickConnect::negotiateExtensions($theirs, $ours);
    }

    /** Initiator: ask the peer whether its administrator decided. @return string state after polling */
    function connect_poll(int $connectionId): string
    {
        $c = connect_connection($connectionId);
        if (!$c || $c['role'] !== 'initiator' || $c['state'] !== 'awaiting_peer_approval') {
            return (string)($c['state'] ?? 'unknown');
        }
        $endpoints = Json::members(Json::decode($c['peer_endpoints'])) ?? [];
        $url = str_replace('{request_id}', rawurlencode((string)$c['request_id']), (string)$endpoints['pairing_status']);
        $proof = Pairing::buildPoll(connect_local_key($connectionId), connect_installation_id(), (string)$c['peer_installation_id'], (string)$c['request_id']);
        $resp = connect_http('POST', $url, ['Content-Type: application/json'], json_encode(['proof' => $proof]), (bool)$c['private_network']);
        $body = Json::members(json_decode($resp['body'], true) ?: []) ?? [];
        if (!$resp['ok']) {
            connect_update($connectionId, ['last_error' => mb_substr($resp['error'] ?: "HTTP {$resp['status']}", 0, 255), 'last_error_at' => date('Y-m-d H:i:s')]);
            return 'awaiting_peer_approval';
        }
        if (($body['status'] ?? '') === 'pending') {
            return 'awaiting_peer_approval';
        }
        if (!isset($body['result'])) {
            connect_update($connectionId, ['state' => 'expired']);
            connect_wipe_keys($connectionId);
            return 'expired';
        }
        $peerKeys = connect_public_keys($connectionId, 'peer');
        $kid = (string)(Jws::unverifiedHeader($body['result'])['kid'] ?? '');
        if (!isset($peerKeys[$kid])) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'result not signed by the acknowledged key', 401);
        }
        $r = Pairing::verifyResult($body['result'], $peerKeys[$kid], connect_installation_id(), (string)$c['peer_installation_id'], (string)$c['request_jti']);
        if ($r['status'] === 'rejected') {
            connect_update($connectionId, ['state' => 'rejected']);
            connect_wipe_keys($connectionId);
            connect_audit('connect.pairing.rejected', $connectionId, "{$c['peer_display_name']} rejected the pairing");
            return 'rejected';
        }
        $granted = array_values(array_filter((array)($r['granted_scopes'] ?? []), 'is_string'));
        $theyAsk = array_values(array_filter((array)($r['requested_scopes'] ?? []), 'is_string'));
        foreach ((array)($r['tenant_grants'] ?? []) as $g) {
            $g = Json::members($g) ?? [];
            // From the responder's view: tenant = its id, remote_tenant = ours (cust-N).
            if (!preg_match('/^cust-([0-9]{1,10})$/', (string)($g['remote_tenant'] ?? ''), $m) || !is_string($g['tenant'] ?? null)) {
                continue;
            }
            db()->prepare('INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, remote_label, scopes, granted_by)
                           VALUES (?, "peer", ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE customer_id = VALUES(customer_id), scopes = VALUES(scopes), active = 1')
                ->execute([$connectionId, (int)$m[1], mb_substr($g['tenant'], 0, 128), mb_substr((string)($g['label'] ?? ''), 0, 200),
                           implode(' ', array_filter((array)($g['scopes'] ?? []), 'is_string')), $c['peer_display_name']]);
        }
        connect_update($connectionId, ['state' => 'awaiting_local_approval', 'peer_scopes_granted' => implode(' ', $granted),
            'peer_requested_scopes' => implode(' ', $theyAsk)]);
        if (!empty($r['endpoints']) && is_array($r['endpoints'])) {
            $eps = array_filter($r['endpoints'], fn($u) => is_string($u) && connect_origin(str_replace(['{connection_id}', '{request_id}'], 'x', $u)) === $c['peer_origin']);
            if ($eps) {
                connect_update($connectionId, ['peer_endpoints' => json_encode(array_merge($endpoints, $eps))]);
            }
        }
        connect_audit('connect.pairing.peer_approved', $connectionId, "{$c['peer_display_name']} approved; waiting for local approval",
            ['granted' => $granted, 'requested' => $theyAsk]);
        return 'awaiting_local_approval';
    }

    /**
     * Our administrator approves: the scopes the peer may use here (a subset of what it asked, never elevated)
     * and which of our customers it may name, with the peer's id for each.
     *
     * @param array<int,string> $customerToPeerTenant our customer id => the peer's tenant id for it
     */
    function connect_approve(int $connectionId, array $scopes, array $customerToPeerTenant, string $actor, bool $reject = false): void
    {
        $c = connect_connection($connectionId);
        if (!$c || $c['state'] !== 'awaiting_local_approval') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'connection is not waiting for approval');
        }
        if (!$reject) {
            connect_require_allowed_peer((string)$c['peer_app_type']);
        }
        if ($reject) {
            connect_update($connectionId, ['state' => 'rejected', 'approved_by' => $actor, 'approved_at' => date('Y-m-d H:i:s')]);
            if ($c['role'] === 'initiator') {
                connect_wipe_keys($connectionId);
            }
            require_once __DIR__ . '/qc_responder.php';
            connect_qc_remove_rules($connectionId);   // a rejected Quick Connect attempt keeps no source rule
            connect_audit('connect.pairing.local_rejected', $connectionId, "Pairing with {$c['peer_display_name']} rejected by {$actor}");
            return;
        }
        if ($c['role'] === 'responder') {
            // We never fetched anything when the unauthenticated request arrived (PROTOCOL.md §5.2); now that an
            // administrator approves, read the peer's discovery and require the identity it signed.
            $url = (string)$c['peer_discovery_url'];
            if (!preg_match('#^https://#', $url)) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, 'the peer did not give an https discovery address');
            }
            $disc = connect_fetch_discovery($url, (bool)$c['private_network']);
            if ($disc['app']['installation_id'] !== $c['peer_installation_id']) {
                throw new ConnectError(ConnectError::IDENTITY_MISMATCH, 'the discovery document belongs to another installation than the one that signed the request', 403);
            }
            connect_update($connectionId, ['peer_origin' => $disc['origin'], 'peer_endpoints' => json_encode($disc['endpoints']),
                'negotiated_extensions' => json_encode(connect_negotiate($disc['document']) ?: new \stdClass()),
                'peer_events' => json_encode(array_values(array_filter((array)($disc['document']['events'] ?? []), 'is_string')))]);
            $c = connect_connection($connectionId);
        }
        $asked = array_values(array_filter(explode(' ', $c['peer_requested_scopes'])));
        $allowed = array_keys(array_filter(CONNECT_SCOPES, fn($s) => $s['available'] && in_array($s['risk'], ['read', 'write'], true)));
        $scopes = array_values(array_intersect($scopes, $asked, $allowed));
        $pdo = db();
        $pdo->beginTransaction();
        try {
            foreach ($customerToPeerTenant as $customerId => $peerTenant) {
                $peerTenant = trim((string)$peerTenant);
                if ($peerTenant === '' || !preg_match(\Agit8or\Connect\Tenants::TENANT_ID_RE, $peerTenant)) {
                    continue;
                }
                $pdo->prepare('INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, scopes, granted_by)
                               VALUES (?, "local", ?, ?, ?, ?) ON DUPLICATE KEY UPDATE customer_id = VALUES(customer_id), scopes = VALUES(scopes),
                               active = 1, granted_by = VALUES(granted_by)')
                    ->execute([$connectionId, (int)$customerId, $peerTenant, implode(' ', array_diff($scopes, ['customers:discover'])), $actor]);
                $pdo->prepare('INSERT INTO connect_mapping_history (connection_id, customer_id, action, detail, actor) VALUES (?, ?, "grant", ?, ?)')
                    ->execute([$connectionId, (int)$customerId, "customer mapped to the peer's {$peerTenant}", $actor]);
            }
            $set = ['local_scopes_granted' => implode(' ', $scopes), 'approved_by' => $actor, 'approved_at' => date('Y-m-d H:i:s'), 'state' => 'active'];
            if ($c['role'] === 'responder') {
                $set['scopes_requested'] = implode(' ', CONNECT_DEFAULT_REQUEST);
            }
            connect_update($connectionId, $set);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        connect_ensure_destination($connectionId, $actor);
        connect_audit('connect.pairing.approved', $connectionId, "Connection to {$c['peer_display_name']} approved by {$actor}",
            ['scopes' => $scopes, 'customers' => array_map('intval', array_keys($customerToPeerTenant))]);
    }

    /** The connection's integration destination (disabled until the administrator adds routing). */
    function connect_ensure_destination(int $connectionId, string $actor): void
    {
        if (connect_destination_for($connectionId) !== null) {
            return;
        }
        $c = connect_connection($connectionId);
        require_once __DIR__ . '/../integrations/destinations.php';
        $name = mb_substr('Connect: ' . ($c['peer_display_name'] ?: $c['peer_app_type']) . ' #' . $connectionId, 0, 100);
        db()->prepare('INSERT INTO integration_destinations (name, type, enabled, config_json, created_by, on_resolve, inbound_ack_enabled)
                       VALUES (?, "agit8or_connect", 1, ?, ?, "resolve", 0)')
            ->execute([$name, json_encode(['connection_id' => $connectionId]), $actor]);
    }

    // --- calling the peer ----------------------------------------------------------------------

    /** A DPoP-bound access token from the peer's token endpoint. @return array{token:string, scopes:string[]} */
    function connect_obtain_token(array $c): array
    {
        $endpoints = Json::members(Json::decode($c['peer_endpoints'] ?: '{}')) ?? [];
        $url = (string)($endpoints['token'] ?? '');
        $key = connect_local_key((int)$c['id']);
        if ($url === '' || $key === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'no token endpoint or key', 400);
        }
        $nonce = null;
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $form = http_build_query(['grant_type' => 'client_credentials', 'client_id' => $c['peer_connection_id'],
                'client_assertion_type' => Tokens::CLIENT_ASSERTION_TYPE,
                'client_assertion' => Tokens::buildClientAssertion($key, (string)$c['peer_connection_id'], $url)]);
            $proof = Tokens::buildDpopProof($key, 'POST', $url, null, null, null, $nonce);
            $resp = connect_http('POST', $url, ['Content-Type: application/x-www-form-urlencoded', "DPoP: {$proof}"], $form, (bool)$c['private_network']);
            $body = Json::members(json_decode($resp['body'], true) ?: []) ?? [];
            if ($resp['status'] === 401 && ($body['error']['code'] ?? $body['error'] ?? '') === 'use_dpop_nonce' && !empty($resp['headers']['dpop-nonce']) && $attempt === 0) {
                $nonce = (string)$resp['headers']['dpop-nonce'];
                continue;
            }
            if (!$resp['ok'] || !is_string($body['access_token'] ?? null)) {
                $code = $body['error']['code'] ?? ($body['error'] ?? null);
                throw new ConnectError(is_string($code) ? $code : ConnectError::TRANSPORT, 'token request failed: ' . (is_string($code) ? $code : ($resp['error'] ?: "HTTP {$resp['status']}")), 502);
            }
            return ['token' => $body['access_token'], 'scopes' => array_values(array_filter(explode(' ', (string)($body['scope'] ?? ''))))];
        }
        throw new ConnectError(ConnectError::TRANSPORT, 'token request failed', 502);
    }

    function connect_call(array $c, string $method, string $endpointName, array $token, ?array $json = null, array $extraHeaders = []): array
    {
        $endpoints = Json::members(Json::decode($c['peer_endpoints'] ?: '{}')) ?? [];
        $url = (string)($endpoints[$endpointName] ?? '');
        if ($url === '' || connect_origin($url) !== $c['peer_origin']) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, "peer has no {$endpointName} endpoint", 400);
        }
        $proof = Tokens::buildDpopProof(connect_local_key((int)$c['id']), $method, $url, accessToken: $token['token']);
        $h = array_merge(["Authorization: DPoP {$token['token']}", "DPoP: {$proof}", 'Accept: application/json'], $extraHeaders);
        if ($json !== null) {
            $h[] = 'Content-Type: application/json';
        }
        $resp = connect_http($method, $url, $h, $json !== null ? json_encode($json) : null, (bool)$c['private_network']);
        return ['ok' => $resp['ok'], 'status' => $resp['status'], 'body' => Json::members(json_decode($resp['body'], true) ?: []) ?? [], 'error' => $resp['error']];
    }

    /**
     * Test connection (PROTOCOL.md §10): discovery identity unchanged, token, permissions, capabilities,
     * signed connect.test. Each check passes, fails or is not tested, with a reason.
     *
     * @return array<string, array{status:string, detail:string}>
     */
    function connect_test(int $connectionId): array
    {
        $c = connect_connection($connectionId);
        $out = ['discovery' => ['status' => 'not_tested', 'detail' => ''], 'token' => ['status' => 'not_tested', 'detail' => ''],
                'permissions' => ['status' => 'not_tested', 'detail' => ''], 'customers' => ['status' => 'not_tested', 'detail' => ''],
                'events' => ['status' => 'not_tested', 'detail' => '']];
        if (!$c || $c['state'] !== 'active') {
            $out['discovery'] = ['status' => 'fail', 'detail' => 'connection is not active'];
            return $out;
        }
        try {
            $d = connect_fetch_discovery($c['peer_discovery_url'], (bool)$c['private_network']);
            $same = $d['app']['installation_id'] === $c['peer_installation_id'] && $d['origin'] === $c['peer_origin'];
            $out['discovery'] = $same ? ['status' => 'pass', 'detail' => "{$d['app']['display_name']} {$d['app']['version']}"]
                                      : ['status' => 'fail', 'detail' => 'the installation at this address is not the one paired'];
            if (!$same) {
                return $out;
            }
            connect_update($connectionId, ['peer_app_version' => mb_substr((string)$d['app']['version'], 0, 40),
                'peer_cert_expires_at' => $d['cert_expires'] !== null ? date('Y-m-d H:i:s', (int)$d['cert_expires']) : null]);
            require_once __DIR__ . '/directory.php';
            if (connect_directory_renegotiate($c, $d['document'])) {
                $c = connect_connection($connectionId);
            }
        } catch (Throwable $e) {
            $out['discovery'] = ['status' => 'fail', 'detail' => mb_substr($e->getMessage(), 0, 200)];
            return $out;
        }
        try {
            $tok = connect_obtain_token($c);
            $out['token'] = ['status' => 'pass', 'detail' => 'DPoP-bound access token obtained'];
            $want = array_values(array_filter(explode(' ', $c['scopes_requested'])));
            $missing = array_diff($want, $tok['scopes'], ['customers:discover']);   // the directory scope is optional and approved separately
            $out['permissions'] = $missing ? ['status' => 'fail', 'detail' => 'not granted: ' . implode(', ', $missing)]
                                           : ['status' => 'pass', 'detail' => implode(', ', $tok['scopes'])];
            $cap = connect_call($c, 'GET', 'capabilities', $tok);
            if ($cap['ok']) {
                $n = count((array)($cap['body']['tenants'] ?? []));
                $out['customers'] = ['status' => $n > 0 ? 'pass' : 'fail', 'detail' => "{$n} customer grant(s) on the peer"];
                connect_sync_peer_grants($c, (array)($cap['body']['tenants'] ?? []));
            } else {
                $out['customers'] = ['status' => 'fail', 'detail' => 'capabilities: ' . ($cap['body']['error']['code'] ?? "HTTP {$cap['status']}")];
            }
        } catch (Throwable $e) {
            $out['token'] = ['status' => 'fail', 'detail' => mb_substr($e->getMessage(), 0, 200)];
        }
        $r = connect_send_event($c, 'connect.test', '', new \stdClass());
        $out['events'] = $r['outcome'] === 'success' ? ['status' => 'pass', 'detail' => 'signed connect.test accepted']
                                                    : ['status' => 'fail', 'detail' => mb_substr($r['error'], 0, 200)];
        connect_audit('connect.test', $connectionId, 'Test connection run', ['result' => array_map(fn($x) => $x['status'], $out)]);
        return $out;
    }

    /**
     * Peer grants as the peer reports them (capabilities, our id for each customer = the tenant there).
     * Only grants naming one of our customer ids (cust-N) are kept.
     */
    function connect_sync_peer_grants(array $c, array $tenants): void
    {
        foreach ($tenants as $t) {
            $t = Json::members($t) ?? [];
            if (preg_match('/^cust-([0-9]{1,10})$/', (string)($t['tenant'] ?? ''), $m)) {
                db()->prepare('INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, scopes, granted_by)
                               VALUES (?, "peer", ?, ?, ?, ?) ON DUPLICATE KEY UPDATE scopes = VALUES(scopes), active = 1')
                    ->execute([(int)$c['id'], (int)$m[1], (string)$t['tenant'], implode(' ', array_filter((array)($t['scopes'] ?? []), 'is_string')),
                               $c['peer_display_name']]);
            }
        }
    }

    // --- lifecycle ---------------------------------------------------------------------------------

    function connect_suspend(int $connectionId, string $actor): void
    {
        connect_update($connectionId, ['state' => 'suspended', 'tokens_not_before' => time()]);
        connect_audit('connect.connection.suspended', $connectionId, "Connection suspended by {$actor}");
    }

    function connect_resume(int $connectionId, string $actor): void
    {
        $c = connect_connection($connectionId);
        if ($c && $c['state'] === 'suspended' && !connect_kill_switch()) {
            connect_update($connectionId, ['state' => 'active']);
            connect_audit('connect.connection.resumed', $connectionId, "Connection resumed by {$actor}");
        }
    }

    /** Kill switch: every API call 503, every active connection suspended; releasing it resumes nothing. */
    function connect_set_kill_switch(bool $on, string $actor): void
    {
        connect_set_setting('connect_kill_switch', $on ? '1' : '0');
        if ($on) {
            db()->exec("UPDATE connect_connections SET state = 'suspended', tokens_not_before = UNIX_TIMESTAMP() WHERE state = 'active'");
        }
        connect_audit($on ? 'connect.kill_switch.engaged' : 'connect.kill_switch.released', null, "Kill switch " . ($on ? 'engaged' : 'released') . " by {$actor}");
    }

    /**
     * Rotate our key (PROTOCOL.md §11): stage a new key, publish it in our endorsed JWKS, and activate it once the
     * peer accepted a token request signed with it; on failure the old key stays active.
     */
    function connect_rotate_key(int $connectionId, string $actor): array
    {
        $c = connect_connection($connectionId);
        if (!$c || $c['state'] !== 'active') {
            return ['ok' => false, 'error' => 'connection is not active'];
        }
        $new = connect_new_local_key($connectionId, 'staged');
        $kid = Keys::thumbprint($new);
        try {
            $endpoints = Json::members(Json::decode($c['peer_endpoints'] ?: '{}')) ?? [];
            $url = (string)$endpoints['token'];
            $form = http_build_query(['grant_type' => 'client_credentials', 'client_id' => $c['peer_connection_id'],
                'client_assertion_type' => Tokens::CLIENT_ASSERTION_TYPE,
                'client_assertion' => Tokens::buildClientAssertion($new, (string)$c['peer_connection_id'], $url)]);
            $resp = connect_http('POST', $url, ['Content-Type: application/x-www-form-urlencoded', 'DPoP: ' . Tokens::buildDpopProof($new, 'POST', $url)],
                $form, (bool)$c['private_network']);
            if (!$resp['ok']) {
                throw new ConnectError(ConnectError::INVALID_CLIENT, 'the peer did not accept the new key (HTTP ' . $resp['status'] . ')');
            }
        } catch (Throwable $e) {
            db()->prepare('UPDATE connect_keys SET state = "failed", private_key_enc = NULL WHERE connection_id = ? AND kid = ? AND owner = "local"')
                ->execute([$connectionId, $kid]);
            connect_audit('connect.key.rotation_failed', $connectionId, 'Key rotation failed; the previous key stays active', ['by' => $actor]);
            return ['ok' => false, 'error' => mb_substr($e->getMessage(), 0, 200)];
        }
        db()->prepare('UPDATE connect_keys SET state = "retiring", retire_after = ? WHERE connection_id = ? AND owner = "local" AND state = "active"')
            ->execute([time() + 86400, $connectionId]);
        db()->prepare('UPDATE connect_keys SET state = "active", activated_at = ? WHERE connection_id = ? AND owner = "local" AND kid = ?')
            ->execute([time(), $connectionId, $kid]);
        connect_audit('connect.key.rotated', $connectionId, 'Connection key rotated (old key accepted for 24 h)', ['by' => $actor, 'kid' => $kid]);
        return ['ok' => true, 'error' => ''];
    }
}
