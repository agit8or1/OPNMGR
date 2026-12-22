<?php
/**
 * Agit8or Connect endpoints served by OPNManager (front controller: connect/index.php, routed by
 * deploy/nginx-agit8or-connect.conf). Order of checks per PROTOCOL.md; every refusal is a ConnectError rendered
 * as the protocol's error body, with no secret in it.
 *
 * @since 3.86.0
 */

require_once __DIR__ . '/core.php';
require_once __DIR__ . '/inbound.php';
require_once __DIR__ . '/qc_responder.php';

use Agit8or\Connect\{Bytes, ConnectError, Json, Jws, Keys, Pairing, Tokens, Webhooks};

if (!function_exists('connect_dispatch')) {
    /**
     * @param array $req ['method', 'path', 'headers' (lower-case keys), 'body', 'ip']
     * @return array{0:int, 1:array<string,string>, 2:array|string} [status, headers, body]
     */
    function connect_dispatch(array $req): array
    {
        $path = rtrim(parse_url($req['path'], PHP_URL_PATH) ?: '/', '/') ?: '/';
        $m = strtoupper($req['method']);
        try {
            if (!connect_enabled()) {
                return [404, [], ['error' => ['code' => 'not_found', 'message' => 'not found']]];
            }
            if ($path === CONNECT_DISCOVERY_PATH && $m === 'GET') {
                return [200, ['Cache-Control' => 'no-store'], connect_discovery_document()];
            }
            if ($path === CONNECT_API . '/health' && $m === 'GET') {
                return [200, [], ['status' => connect_kill_switch() ? 'kill_switch' : 'ok', 'protocol' => 'agit8or-connect/1',
                                  'installation_id' => connect_installation_id(), 'time' => time()]];
            }
            if (connect_kill_switch()) {
                throw new ConnectError(ConnectError::KILL_SWITCH, 'connections are suspended on this installation', 503);
            }
            if ($path === CONNECT_API . '/pairing/requests' && $m === 'POST') {
                return connect_handle_pairing_request($req);
            }
            if (preg_match('#^' . preg_quote(CONNECT_API, '#') . '/pairing/requests/([A-Za-z0-9_-]{8,64})/status$#', $path, $mm) && $m === 'POST') {
                return connect_handle_pairing_status($mm[1], $req);
            }
            if ($path === \Agit8or\Connect\QuickConnect::EXCHANGE_PATH && $m === 'POST') {
                return connect_qc_handle_exchange($req);
            }
            if ($path === CONNECT_API . '/token' && $m === 'POST') {
                return connect_handle_token($req);
            }
            if (preg_match('#^' . preg_quote(CONNECT_API, '#') . '/connections/([0-9a-f-]{36})/jwks$#', $path, $mm) && $m === 'GET') {
                return connect_handle_jwks($mm[1]);
            }
            if ($path === CONNECT_API . '/events' && $m === 'POST') {
                return connect_handle_event($req);
            }
            if ($path === CONNECT_API . '/test' && $m === 'POST') {
                return connect_handle_test($req);
            }
            // Authenticated GET resources (customer-directory/1 since 3.138.0, inc/connect/directory.php).
            $getRoutes = [CONNECT_API . '/capabilities' => 'connect_handle_capabilities', CONNECT_API . '/customer-directory' => 'connect_handle_customer_directory'];
            if ($m === 'GET' && isset($getRoutes[$path])) {
                require_once __DIR__ . '/directory.php';
                return $getRoutes[$path]($req);
            }
            return [404, [], ['error' => ['code' => 'not_found', 'message' => 'not found']]];
        } catch (ConnectError $e) {
            $h = $e instanceof \Agit8or\Connect\DpopNonceRequired ? ['DPoP-Nonce' => $e->nonce] : [];
            if ($e->status === 401) {
                $h['WWW-Authenticate'] = 'DPoP error="' . $e->errorCode . '"';
            }
            return [$e->status, $h, $e->asArray()];
        } catch (Throwable $e) {
            error_log('OPNMGR connect: endpoint error: ' . $e->getMessage());
            return [500, [], ['error' => ['code' => 'server_error', 'message' => 'internal error']]];
        }
    }

    function connect_json_body(array $req): array
    {
        if (strlen($req['body']) > 1048576) {
            throw new ConnectError(ConnectError::TOO_LARGE, 'body too large', 413);
        }
        $m = Json::members(Json::decode($req['body'] !== '' ? $req['body'] : '{}'));
        if ($m === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'body must be a JSON object');
        }
        return $m;
    }

    /** Pairing endpoints: bounded per source address and globally (the code space does the rest). */
    function connect_rate_limit(string $bucket, string $ip, int $perMinute): void
    {
        $replay = new ConnectDbReplayStore();
        $slot = intdiv(time(), 60);
        for ($i = 0; $i < $perMinute; $i++) {
            if ($replay->add("rl-{$bucket}", "{$ip}|{$slot}|{$i}", ($slot + 2) * 60)) {
                return;
            }
        }
        throw new ConnectError(ConnectError::RATE_LIMITED, 'too many requests', 429);
    }

    // --- pairing (we are the responder) --------------------------------------------------------

    function connect_handle_pairing_request(array $req): array
    {
        connect_rate_limit('pair-ip', $req['ip'], 10);
        connect_rate_limit('pair-all', 'all', 60);
        $body = connect_json_body($req);
        // The request is signed by a key carried in its own header: a valid signature authenticates nothing,
        // so nothing is recorded until the code matched.
        [$claims, $initiatorJwk] = Pairing::verifyRequest($body['request'] ?? null, connect_installation_id(), null);
        connect_require_allowed_peer((string)((Json::members($claims['app']) ?? [])['type'] ?? ''));
        $invites = db()->query("SELECT * FROM connect_pairing WHERE kind = 'code_invitation' AND used_at IS NULL AND expires_at > " . time())->fetchAll(PDO::FETCH_ASSOC);
        if (!$invites) {
            throw new ConnectError(ConnectError::PAIRING_LOCKED, 'no open invitation; create a new pairing code', 403);
        }
        $pepper = connect_pairing_pepper();
        $hit = null;
        foreach ($invites as $inv) {
            if (Pairing::codeMatches((string)$claims['pairing_code'], (string)$inv['code_hash'], $pepper)) {
                $hit = $inv;
                break;
            }
        }
        if ($hit === null) {
            // Every wrong code counts against every open invitation; 5 failures burn them all.
            db()->exec("UPDATE connect_pairing SET failed_attempts = failed_attempts + 1 WHERE kind = 'code_invitation' AND used_at IS NULL");
            db()->exec("UPDATE connect_pairing SET used_at = NOW() WHERE kind = 'code_invitation' AND used_at IS NULL AND failed_attempts >= " . Pairing::MAX_ATTEMPTS);
            connect_audit('connect.pairing.wrong_code', null, 'Pairing request with a wrong code', ['ip' => $req['ip']]);
            throw new ConnectError(ConnectError::INVALID_PAIRING_CODE, 'pairing code not valid', 403);
        }
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $claim = $pdo->prepare('UPDATE connect_pairing SET used_at = NOW() WHERE id = ? AND used_at IS NULL');
            $claim->execute([$hit['id']]);
            if ($claim->rowCount() !== 1) {
                throw new ConnectError(ConnectError::INVALID_PAIRING_CODE, 'pairing code not valid', 403);
            }
            Pairing::recordRequest(new ConnectDbReplayStore(), $claims);
            $uuid = Bytes::uuid4();
            $requestId = Bytes::randomToken(18);
            $app = Json::members($claims['app']) ?? [];
            $pdo->prepare('INSERT INTO connect_connections (uuid, peer_connection_id, role, flow, state, peer_app_type, peer_display_name,
                               peer_app_version, peer_installation_id, peer_discovery_url, request_id, request_jti, peer_requested_scopes, created_by)
                           VALUES (?, ?, "responder", "code", "awaiting_local_approval", ?, ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([$uuid, (string)$claims['connection_id'], mb_substr((string)($app['type'] ?? ''), 0, 40),
                           mb_substr((string)($app['display_name'] ?? ''), 0, 120), mb_substr((string)($app['version'] ?? ''), 0, 40),
                           (string)$claims['iss'], mb_substr((string)($claims['discovery_url'] ?? ''), 0, 512), $requestId, (string)$claims['jti'],
                           implode(' ', array_filter((array)($claims['requested_scopes'] ?? []), 'is_string')), $hit['created_by']]);
            $connId = (int)$pdo->lastInsertId();
            connect_store_peer_key($connId, $initiatorJwk);
            $key = connect_new_local_key($connId);
            $ack = Pairing::buildAck($key, connect_app(), (string)$claims['iss'], $requestId, (string)$claims['jti'], $uuid);
            $th = Pairing::transcriptHash($body['request'], (string)$claims['jti'], (string)$claims['iss'], $initiatorJwk['kid'],
                connect_installation_id(), Keys::thumbprint($key));
            connect_update($connId, ['transcript_hash' => $th, 'sas' => Pairing::shortAuthenticationString($th)]);
            // Proposed tenants are only stored for the administrator to map; nothing is granted here.
            $data = ['proposed_tenants' => array_slice(array_values(array_filter((array)($claims['proposed_tenants'] ?? []), 'is_array')), 0, 500)];
            $pdo->prepare('UPDATE connect_pairing SET connection_id = ?, data = ? WHERE id = ?')->execute([$connId, json_encode($data), $hit['id']]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        connect_audit('connect.pairing.requested', $connId, "Pairing request from {$app['display_name']} accepted for administrator review",
            ['peer_installation' => $claims['iss'], 'sas' => Pairing::shortAuthenticationString($th)]);
        return [202, [], ['request_id' => $requestId, 'ack' => $ack]];
    }

    function connect_pairing_pepper(): string
    {
        $master = opnmgr_master_key();
        if ($master === null) {
            throw new ConnectError('key_unavailable', 'OPNMGR_MASTER_KEY is not configured', 503);
        }
        return hash_hkdf('sha256', $master, 32, 'agit8or-connect/1 pairing-code-pepper', 'opnmgr');
    }

    function connect_handle_pairing_status(string $requestId, array $req): array
    {
        connect_rate_limit('poll-ip', $req['ip'], 30);
        $s = db()->prepare('SELECT * FROM connect_connections WHERE request_id = ? AND role = "responder"');
        $s->execute([$requestId]);
        $c = $s->fetch(PDO::FETCH_ASSOC);
        if (!$c) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'unknown pairing request', 404);
        }
        connect_qc_check_source((int)$c['id'], (string)$req['ip']);   // Quick Connect temporary rule, before authentication
        $peer = connect_public_keys((int)$c['id'], 'peer');
        $body = connect_json_body($req);
        $proof = $body['proof'] ?? null;
        $kid = (string)(Jws::unverifiedHeader($proof)['kid'] ?? '');
        if (!isset($peer[$kid])) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'status proof signed by an unknown key', 401);
        }
        Pairing::verifyPoll($proof, $peer[$kid],
            (string)$c['peer_installation_id'], connect_installation_id(), $requestId, new ConnectDbReplayStore());
        if ($c['state'] === 'awaiting_local_approval') {
            return [200, [], ['status' => 'pending']];
        }
        if (!in_array($c['state'], ['active', 'rejected', 'suspended', 'awaiting_peer_approval'], true)) {
            return [200, [], ['status' => 'expired']];
        }
        $status = $c['state'] === 'rejected' ? 'rejected' : 'approved';
        $grants = [];
        foreach (connect_grants((int)$c['id'], 'local') as $g) {
            $grants[] = ['tenant' => connect_tenant_id((int)$g['customer_id']), 'remote_tenant' => $g['remote_tenant_id'],
                         'label' => $g['remote_label'], 'scopes' => array_values(array_filter(explode(' ', $g['scopes'])))];
        }
        $result = Pairing::buildResult(connect_local_key((int)$c['id']), connect_installation_id(), (string)$c['peer_installation_id'],
            $requestId, (string)$c['request_jti'], $status, (string)$c['uuid'],
            array_values(array_filter(explode(' ', $c['local_scopes_granted']))), $grants,
            array_values(array_filter(explode(' ', $c['scopes_requested']))), connect_discovery_document()['endpoints']);
        return [200, [], ['status' => $status, 'result' => $result]];
    }

    function connect_grants(int $connectionId, string $direction): array
    {
        $s = db()->prepare('SELECT * FROM connect_tenant_grants WHERE connection_id = ? AND direction = ? AND active = 1');
        $s->execute([$connectionId, $direction]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }

    // --- tokens ----------------------------------------------------------------------------------

    function connect_handle_token(array $req): array
    {
        parse_str($req['body'], $form);
        if (($form['grant_type'] ?? '') !== 'client_credentials' || ($form['client_assertion_type'] ?? '') !== Tokens::CLIENT_ASSERTION_TYPE) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'client_credentials with private_key_jwt required');
        }
        $assertion = (string)($form['client_assertion'] ?? '');
        $clientId = (string)(Jws::unverifiedPayload($assertion)['iss'] ?? '');
        $c = preg_match('/^[0-9a-f-]{36}$/', $clientId) ? connect_connection_by_uuid($clientId) : null;
        if (!$c) {
            throw new ConnectError(ConnectError::INVALID_CLIENT, 'unknown client', 401);
        }
        connect_qc_check_source((int)$c['id'], (string)$req['ip']);
        if ($c['state'] !== 'active') {
            throw new ConnectError(ConnectError::CONNECTION_INACTIVE, 'connection is not active', 403);
        }
        $peer = connect_public_keys((int)$c['id'], 'peer');
        $akid = (string)(Jws::unverifiedHeader($assertion)['kid'] ?? '');
        if ($akid !== '' && !isset($peer[$akid]) && connect_refresh_peer_keys($c)) {
            $peer = connect_public_keys((int)$c['id'], 'peer');
        }
        $tokenUrl = connect_base_url() . CONNECT_API . '/token';
        Tokens::verifyClientAssertion($assertion, $peer, $clientId, $tokenUrl, new ConnectDbReplayStore());
        [$jkt] = Tokens::verifyDpopProof($req['headers']['dpop'] ?? '', 'POST', $tokenUrl, new ConnectDbReplayStore(), null, null, null, array_keys($peer));
        $granted = array_values(array_filter(explode(' ', $c['local_scopes_granted'])));
        $asked = isset($form['scope']) ? \Agit8or\Connect\Scopes::parse((string)$form['scope']) : $granted;
        $scopes = array_values(array_intersect($asked, $granted));
        if ($asked && !$scopes) {
            throw new ConnectError(ConnectError::INVALID_SCOPE, 'none of the requested scopes is granted');
        }
        [$token, $claims] = Tokens::issueAccessToken(connect_local_key((int)$c['id']), connect_installation_id(), $clientId, $scopes, $jkt);
        connect_update((int)$c['id'], ['last_success_at' => date('Y-m-d H:i:s')]);
        return [200, ['Cache-Control' => 'no-store'], ['access_token' => $token, 'token_type' => 'DPoP',
                     'expires_in' => $claims['exp'] - $claims['iat'], 'scope' => $claims['scope']]];
    }

    /** Authenticate a resource call; returns [connection row, token claims]. */
    function connect_authenticate(array $req, string $path): array
    {
        $url = connect_base_url() . $path;
        [$claims, $clientId] = Tokens::authenticateResourceRequest((string)($req['headers']['authorization'] ?? ''),
            (string)($req['headers']['dpop'] ?? ''), $req['method'], $url, connect_installation_id(),
            function (string $cid) {
                $c = connect_connection_by_uuid($cid);
                return $c ? connect_public_keys((int)$c['id'], 'local') : [];
            }, new ConnectDbReplayStore());
        $c = connect_connection_by_uuid($clientId);
        if (!$c || $c['state'] !== 'active') {
            throw new ConnectError(ConnectError::CONNECTION_INACTIVE, 'connection is not active', 403);
        }
        connect_require_allowed_peer((string)$c['peer_app_type']);
        // Binding check: the connection these credentials prove must be admitted by its own temporary rule.
        connect_qc_check_source((int)$c['id'], (string)$req['ip']);
        if ($c['tokens_not_before'] !== null && (int)$claims['iat'] < (int)$c['tokens_not_before']) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'token issued before the connection was suspended or rotated', 401);
        }
        $granted = array_values(array_filter(explode(' ', $c['local_scopes_granted'])));
        $claims['scopes'] = array_values(array_intersect($claims['scopes'], $granted));
        return [$c, $claims];
    }

    function connect_handle_jwks(string $uuid): array
    {
        $c = connect_connection_by_uuid($uuid);
        if (!$c || in_array($c['state'], ['revoked', 'rejected', 'expired'], true)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'unknown connection', 404);
        }
        $s = db()->prepare('SELECT public_jwk FROM connect_keys WHERE connection_id = ? AND owner = "local" AND state IN ("staged","active","retiring")');
        $s->execute([$c['id']]);
        $keys = array_map(fn($r) => Json::decode($r['public_jwk']), $s->fetchAll(PDO::FETCH_ASSOC));
        return [200, [], Keys::endorsedJwks(connect_local_key((int)$c['id']), $keys, connect_installation_id(), $uuid)];
    }

    function connect_handle_test(array $req): array
    {
        [$c, $claims] = connect_authenticate($req, CONNECT_API . '/test');
        $out = ['ok' => true, 'connection_id' => $c['uuid'], 'scopes' => $claims['scopes'], 'protocol' => 'agit8or-connect/1', 'time' => time()];
        $tenant = $req['headers']['agit8or-tenant'] ?? null;
        if ($tenant !== null) {
            try {
                connect_authorize_tenant($c, $tenant, 'events:publish', $claims['scopes']);
                $out['tenant'] = 'granted';
            } catch (ConnectError $e) {
                $out['tenant'] = $e->errorCode;
            }
        }
        connect_update((int)$c['id'], ['last_success_at' => date('Y-m-d H:i:s')]);
        return [200, [], $out];
    }

    function connect_handle_capabilities(array $req): array
    {
        [$c, $claims] = connect_authenticate($req, CONNECT_API . '/capabilities');
        if (!in_array('connection:read', $claims['scopes'], true)) {
            throw new ConnectError(ConnectError::INSUFFICIENT_SCOPE, 'connection:read required', 403);
        }
        $tenants = array_map(fn($g) => ['tenant' => $g['remote_tenant_id'], 'scopes' => array_values(array_filter(explode(' ', $g['scopes'])))],
            connect_grants((int)$c['id'], 'local'));
        return [200, [], ['connection_id' => $c['uuid'], 'scopes' => $claims['scopes'], 'events' => CONNECT_INBOUND_EVENTS, 'tenants' => $tenants]];
    }

    /** Resolve a tenant named by the peer (its own id) through OUR grants for this connection only. */
    function connect_authorize_tenant(array $c, mixed $tenant, string $scope, array $tokenScopes): array
    {
        return \Agit8or\Connect\Tenants::authorize(function ($connUuid, $remote) use ($c) {
            $s = db()->prepare('SELECT * FROM connect_tenant_grants WHERE connection_id = ? AND direction = "local" AND remote_tenant_id = ?');
            $s->execute([$c['id'], $remote]);
            $g = $s->fetch(PDO::FETCH_ASSOC);
            return $g ? ['connection_id' => $c['uuid'], 'remote_tenant_id' => $g['remote_tenant_id'], 'local_tenant' => (int)$g['customer_id'],
                         'scopes' => array_values(array_filter(explode(' ', $g['scopes']))), 'active' => (bool)$g['active']] : null;
        }, $c['uuid'], $tenant, $scope, $tokenScopes);
    }

    // --- events ----------------------------------------------------------------------------------

    function connect_handle_event(array $req): array
    {
        $connUuid = (string)($req['headers']['agit8or-connection'] ?? '');
        $c = preg_match('/^[0-9a-f-]{36}$/', $connUuid) ? connect_connection_by_uuid($connUuid) : null;
        if (!$c) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'unknown connection', 401);
        }
        connect_qc_check_source((int)$c['id'], (string)$req['ip']);
        if ($c['state'] !== 'active') {
            throw new ConnectError(ConnectError::CONNECTION_INACTIVE, 'connection is not active', 403);
        }
        connect_require_allowed_peer((string)$c['peer_app_type']);
        $kidIn = (string)($req['headers']['agit8or-key-id'] ?? '');
        if ($kidIn !== '' && !isset(connect_public_keys((int)$c['id'], 'peer')[$kidIn])) {
            connect_refresh_peer_keys($c);   // the peer may have rotated; new keys only via an endorsement we trust
        }
        [$eid] = Webhooks::verify($req['headers'], $req['body'], connect_public_keys((int)$c['id'], 'peer'),
            (string)$c['peer_installation_id'], connect_installation_id(), $connUuid);
        $env = Webhooks::validateEnvelope(Json::decode($req['body']), $eid, (string)$c['peer_installation_id'], connect_installation_id());
        if ($env['loop']) {
            return [200, [], ['status' => 'ignored_loop']];
        }
        $dup = db()->prepare('SELECT 1 FROM connect_inbound_events WHERE connection_id = ? AND event_id = ?');
        $dup->execute([$c['id'], $eid]);
        if ($dup->fetchColumn()) {
            return [200, [], ['status' => 'duplicate']];
        }
        return connect_accept_event($c, $env);
    }
}
