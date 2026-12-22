<?php
/**
 * Quick Connect (qc-bootstrap/1 + qc-source-binding/1), OPNManager as the RESPONDER (QUICK_CONNECT_SPECIFICATION.md
 * §5.2-§5.7, §7.2; QUICK_CONNECT_IMPLEMENTATION.md §4).
 *
 *   1. The other application's administrator starts Quick Connect there; their browser arrives at
 *      connect_qc_authorize.php (advertised as qc_authorize; the conventional entry point
 *      /agit8or-connect/qc-authorize is a 303 to it, deploy/nginx-agit8or-connect.conf) with a signed invitation.
 *   2. Our administrator (connect.manage, normal sign-in and 2FA) sees the review: the invitation is verified once
 *      (connect_qc_review_open) and the review is bound to that administrator and session.
 *   3. Approve (CSRF-checked POST, connect_qc_review_decide): new connection key K_B, a one-time code (stored only as
 *      SHA-256), the signed accept, and a TEMPORARY SOURCE RULE admitting exactly the invitation's egress for at most
 *      TEMPORARY_RULE_TTL. 303 back to the initiator with accept, code and state. Deny: error=access_denied.
 *   4. POST qc_exchange (connect_qc_handle_exchange): the source layer first (the grant named by the code hash read
 *      from the unverified payload; its live rule must contain the caller's address, else 403
 *      source_not_authorised and nothing recorded), then the SDK's normative verification (PKCE, DPoP bound to the
 *      invitation key with jti replay storage and iat window, code expiry and single use), all in one transaction
 *      with our state change. Answer: the v1 202 with an ack signed by K_B.
 *   5. From here on it is the v1 pairing: our administrator compares the SAS on Connected Applications and approves
 *      (connect_approve, which reads the initiator's discovery from the invitation base and requires its signed
 *      installation id), the initiator polls pairing_status, and the credentials are the v1 ones (private_key_jwt +
 *      DPoP against the keys stored here), issued by the same code as for the pairing-code flow.
 *
 * The temporary rule is an application-level allowlist entry (connect_qc_source_rules), not a firewall rule:
 * OPNManager is not the firewall in front of itself. While it is live it binds the connection's pairing_status,
 * token, API and event calls to the declared egress; it expires by its own time and is removed when the attempt
 * fails, is rejected or revoked. OPNManager has no installation-wide default-deny source policy, so after the rule
 * expires the connection's calls are authenticated exactly like a pairing-code connection's.
 */

require_once __DIR__ . '/core.php';

use Agit8or\Connect\{Bytes, ConnectError, Json, Jws, Keys, Pairing, QuickConnect as QC};

if (!function_exists('connect_qc_review_binding')) {
    /** Keyed hash of the administrator's session token: a review is only ever shown or decided in that session. */
    function connect_qc_review_binding(string $sessionToken): string
    {
        if (strlen($sessionToken) < 16) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'no administrator session', 400);
        }
        return hash_hmac('sha256', $sessionToken, 'agit8or-connect qc-review session binding');
    }

    function connect_qc_exchange_url(): string
    {
        return connect_base_url() . QC::EXCHANGE_PATH;
    }

    /**
     * The administrator's browser arrived with ?invitation=…&state=…. Verifies the invitation (spec §5.3, normative
     * order, single use), or re-displays a review this administrator already opened in this session.
     * Refusals throw ConnectError; the page shows them and never redirects (open-redirect protection).
     *
     * @return array the review to display (connect_qc_review_view)
     */
    function connect_qc_review_open(string $query, int $userId, string $sessionToken, ?int $now = null): array
    {
        $now ??= time();
        $binding = connect_qc_review_binding($sessionToken);
        $q = QC::parseQuery($query);   // a repeated parameter is refused
        $inv = $q['invitation'] ?? null;
        $state = $q['state'] ?? null;
        if (!is_string($inv) || $inv === '') {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'no invitation in the request');
        }
        if (!is_string($state) || strlen($state) < 22 || strlen($state) > 128 || !preg_match('/^[A-Za-z0-9_-]+$/D', $state)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'state missing or malformed');
        }
        // Reviews are rate limited per administrator and installation-wide, durably (before the invitation is consumed).
        require_once __DIR__ . '/server.php';
        connect_rate_limit('qc-review', "user-{$userId}", 10);
        connect_rate_limit('qc-review-all', 'all', 30);
        $reviewId = Bytes::randomToken(32);
        // Re-display: the same invitation, opened by the same administrator in the same session, still undecided.
        $s = db()->prepare('SELECT * FROM connect_qc_reviews WHERE invitation_hash = ? AND user_id = ? AND session_binding = ?
                            AND decision IS NULL AND expires_at > ? ORDER BY id DESC LIMIT 1');
        $s->execute([hash('sha256', $inv), $userId, $binding, $now]);
        $existing = $s->fetch(PDO::FETCH_ASSOC);
        if ($existing && hash_equals((string)$existing['browser_state'], $state)) {
            db()->prepare('UPDATE connect_qc_reviews SET review_hash = ? WHERE id = ?')->execute([hash('sha256', $reviewId), $existing['id']]);
            return connect_qc_review_view(Jws::unverifiedPayload($existing['invitation']), $reviewId);
        }
        QC::checkBase(connect_base_url());   // our own public address must be canonical (§4.3) to be the audience
        [$claims, $jwk] = QC::verifyInvitation($inv, connect_base_url(), new ConnectDbReplayStore($now), $now, connect_installation_id());
        db()->prepare('INSERT INTO connect_qc_reviews (review_hash, invitation_hash, user_id, session_binding, invitation, initiator_jwk,
                           browser_state, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([hash('sha256', $reviewId), hash('sha256', $inv), $userId, $binding, $inv, json_encode($jwk), $state,
                       (int)$claims['exp'] + QC::SKEW]);
        $app = Json::members($claims['app']) ?? [];
        connect_audit('connect.qc.review', null, 'Quick Connect invitation from ' . mb_substr((string)($app['display_name'] ?? ''), 0, 60) . ' opened for review',
            ['initiator' => $claims['iss'], 'origin' => QC::originOf($claims['base']), 'egress' => QC::egressNets($claims['egress'])]);
        return connect_qc_review_view($claims, $reviewId);
    }

    /** What the review page shows. Only values from the verified invitation; nothing secret. */
    function connect_qc_review_view(array $claims, string $reviewId): array
    {
        $app = Json::members($claims['app']) ?? [];
        $egress = [];
        foreach ($claims['egress'] as $e) {
            $e = Json::members($e) ?? [];
            $egress[] = ['net' => (string)$e['net'], 'note' => (string)($e['note'] ?? ''), 'private' => QC::isPrivateNet((string)$e['net'])];
        }
        $grantable = array_keys(array_filter(CONNECT_SCOPES, fn($s) => $s['available'] && in_array($s['risk'], ['read', 'write'], true)));
        $scopes = [];
        foreach ((array)($claims['requested_scopes'] ?? []) as $sc) {
            $scopes[] = ['scope' => (string)$sc, 'grantable' => in_array($sc, $grantable, true),
                         'description' => (string)(CONNECT_SCOPES[$sc]['description'] ?? '')];
        }
        $blockers = connect_qc_blockers((string)$claims['iss']);
        return [
            'review_id' => $reviewId,
            'initiator' => ['display_name' => (string)($app['display_name'] ?? ''), 'type' => (string)($app['type'] ?? ''),
                            'version' => (string)($app['version'] ?? ''), 'installation_id' => (string)$claims['iss'],
                            'base' => (string)$claims['base'], 'origin' => QC::originOf($claims['base']),
                            'callback_origin' => QC::originOf($claims['redirect_uri'])],
            'egress' => $egress, 'scopes' => $scopes, 'expires_at' => (int)$claims['exp'],
            'extensions' => QC::normalizeExtensions($claims['extensions'] ?? null),
            'blockers' => $blockers, 'egress_default' => connect_setting('connect_qc_egress', ''),
        ];
    }

    /** Local reasons an approval is refused (re-checked on the POST). */
    function connect_qc_blockers(string $initiatorInstallation): array
    {
        $out = [];
        if ($initiatorInstallation === connect_installation_id()) {
            $out[] = 'The invitation claims to come from this installation.';
        }
        // A claimed installation id that is already connected would need a second administrator
        // (QUICK_CONNECT_IMPLEMENTATION.md §4.4); OPNManager has no second-administrator workflow, so it is refused.
        $s = db()->prepare("SELECT COUNT(*) FROM connect_connections WHERE peer_installation_id = ?
                            AND state IN ('active','suspended','awaiting_local_approval','awaiting_peer_approval')");
        $s->execute([$initiatorInstallation]);
        if ((int)$s->fetchColumn() > 0) {
            $out[] = 'An installation with this id is already connected or pairing. Revoke that connection first.';
        }
        if (connect_kill_switch()) {
            $out[] = 'The Agit8or Connect kill switch is engaged.';
        }
        return $out;
    }

    /**
     * Approve or deny a review. Returns the URL to 303 the browser to (the initiator's signed redirect_uri).
     *
     * @param string[] $ourEgress this installation's outbound address(es) as the initiator sees them
     */
    function connect_qc_review_decide(string $reviewId, int $userId, string $sessionToken, bool $approve, array $ourEgress,
                                      string $actor, ?int $now = null): string
    {
        $now ??= time();
        $s = db()->prepare('SELECT * FROM connect_qc_reviews WHERE review_hash = ? AND user_id = ? AND session_binding = ?');
        $s->execute([hash('sha256', $reviewId), $userId, connect_qc_review_binding($sessionToken)]);
        $rv = $s->fetch(PDO::FETCH_ASSOC);
        if (!$rv || $rv['decision'] !== null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'unknown or already decided review', 400);
        }
        if ((int)$rv['expires_at'] <= $now) {
            throw new ConnectError(ConnectError::INVITATION_EXPIRED, 'the invitation expired; start Quick Connect again from the other application', 400);
        }
        $inv = (string)$rv['invitation'];
        $claims = Jws::unverifiedPayload($inv);   // verified when the review was opened
        $state = (string)$rv['browser_state'];
        $egress = [];
        if ($approve) {
            $egress = QC::egressEntries(array_values(array_filter(array_map('trim', $ourEgress), fn($x) => $x !== '')));   // invalid_egress: form shown again
            QC::checkBase(connect_base_url());
        }
        $claim = db()->prepare('UPDATE connect_qc_reviews SET decision = ?, decided_at = NOW() WHERE id = ? AND decision IS NULL');
        $claim->execute([$approve ? 'approved' : 'denied', $rv['id']]);
        if ($claim->rowCount() !== 1) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'review already decided', 400);
        }
        $app = Json::members($claims['app']) ?? [];
        $who = mb_substr((string)($app['display_name'] ?? ''), 0, 60);
        if (!$approve) {
            connect_audit('connect.qc.denied', null, "Quick Connect from {$who} denied by {$actor}", ['initiator' => $claims['iss']]);
            return QC::authorizationResponseUrl((string)$claims['redirect_uri'], $state, error: ConnectError::ACCESS_DENIED);
        }
        if (connect_kill_switch()) {
            return QC::authorizationResponseUrl((string)$claims['redirect_uri'], $state, error: ConnectError::KILL_SWITCH);
        }
        if (connect_qc_blockers((string)$claims['iss'])) {
            connect_audit('connect.qc.refused', null, "Quick Connect from {$who} refused: installation already connected or self", ['initiator' => $claims['iss']]);
            return QC::authorizationResponseUrl((string)$claims['redirect_uri'], $state, error: ConnectError::ACCESS_DENIED);
        }
        if (!in_array((string)($app['type'] ?? ''), connect_allowed_peers(), true)) {
            connect_audit('connect.qc.refused', null, "Quick Connect from {$who} refused: not an allowed peer (the hub only)", ['initiator' => $claims['iss']]);
            return QC::authorizationResponseUrl((string)$claims['redirect_uri'], $state, error: ConnectError::ACCESS_DENIED);
        }
        $requested = array_values(array_filter((array)($claims['requested_scopes'] ?? []), 'is_string'));
        $code = QC::generateCode();
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $uuid = Bytes::uuid4();
            $pdo->prepare('INSERT INTO connect_connections (uuid, peer_connection_id, role, flow, state, peer_app_type, peer_display_name, peer_app_version,
                               peer_installation_id, peer_origin, peer_discovery_url, peer_requested_scopes, created_by)
                           VALUES (?, ?, "responder", "qc-bootstrap/1", "pending_pairing", ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([$uuid, (string)$claims['attempt'], mb_substr((string)($app['type'] ?? ''), 0, 40), mb_substr((string)($app['display_name'] ?? ''), 0, 120),
                           mb_substr((string)($app['version'] ?? ''), 0, 40), (string)$claims['iss'], QC::originOf($claims['base']),
                           mb_substr((string)$claims['base'] . CONNECT_DISCOVERY_PATH, 0, 512), implode(' ', $requested), $actor]);
            $connId = (int)$pdo->lastInsertId();
            $key = connect_new_local_key($connId);
            $accept = QC::buildAccept($key, connect_app(), $claims, $inv, $uuid, connect_base_url(), $egress, $code,
                CONNECT_QC_RESPONDER_EXTENSIONS, $now);
            connect_qc_create_grant($connId, $inv, Json::decode((string)$rv['initiator_jwk']), $accept, Bytes::sha256Hex($code),
                $now + QC::CODE_TTL, QC::egressNets($claims['egress']), $now + QC::TEMPORARY_RULE_TTL, $actor);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        connect_set_setting('connect_qc_egress', implode(' ', QC::egressNets($egress)));
        connect_audit('connect.qc.authorised', $connId, "Quick Connect from {$who} authorised by {$actor}; temporary source rule for "
            . implode(', ', QC::egressNets($claims['egress'])) . ' (' . intdiv(QC::TEMPORARY_RULE_TTL, 60) . ' minutes)',
            ['initiator' => $claims['iss'], 'egress' => QC::egressNets($claims['egress'])]);
        return QC::authorizationResponseUrl((string)$claims['redirect_uri'], $state, $code, $accept);
    }

    /**
     * Record a responder grant (spec §10: code SHA-256, code expiry, accept, verified invitation and K_A) and its
     * temporary source rule. Runs inside the caller's transaction.
     *
     * @param string[] $nets canonical networks from the verified invitation egress
     * @return int the connect_pairing id
     */
    function connect_qc_create_grant(int $connId, string $invitationJws, array $initiatorJwk, string $acceptJws, string $codeSha256,
                                     int $codeExpiresAt, array $nets, int $ruleExpiresAt, string $actor): int
    {
        $claims = Jws::unverifiedPayload($invitationJws);
        db()->prepare('INSERT INTO connect_pairing (kind, code_hash, attempt, connection_id, data, created_by, expires_at)
                       VALUES ("qc_responder", ?, ?, ?, ?, ?, ?)')
            ->execute([$codeSha256, (string)$claims['attempt'], $connId,
                       json_encode(['invitation' => $invitationJws, 'initiator_jwk' => $initiatorJwk, 'accept' => $acceptJws]), $actor, $codeExpiresAt]);
        $pairingId = (int)db()->lastInsertId();
        db()->prepare('INSERT INTO connect_qc_source_rules (connection_id, pairing_id, purpose, nets, expires_at) VALUES (?, ?, "pairing", ?, ?)')
            ->execute([$connId, $pairingId, json_encode(array_values($nets)), min($ruleExpiresAt, $codeExpiresAt - QC::CODE_TTL + QC::TEMPORARY_RULE_TTL)]);
        return $pairingId;
    }

    // --- the temporary source rule --------------------------------------------------------------------

    function connect_qc_source_refusal(): ConnectError
    {
        // Same answer for an unknown code, an expired rule and an address outside it (§7.3): reveals nothing.
        return new ConnectError(ConnectError::SOURCE_NOT_AUTHORISED, 'This address is not authorised for Agit8or Connect.', 403);
    }

    /** @return array<int, array{id:int, nets:string[]}> live rules of a connection */
    function connect_qc_live_rules(int $connId, ?int $now = null): array
    {
        $s = db()->prepare('SELECT id, nets FROM connect_qc_source_rules WHERE connection_id = ? AND removed_at IS NULL AND expires_at > ?');
        $s->execute([$connId, $now ?? time()]);
        return array_map(fn($r) => ['id' => (int)$r['id'], 'nets' => array_values(array_filter((array)json_decode((string)$r['nets'], true), 'is_string'))],
            $s->fetchAll(PDO::FETCH_ASSOC));
    }

    function connect_qc_rule_admits(array $nets, string $ip): bool
    {
        return $ip !== '' && QC::sourceInEgress($ip, array_map(fn($n) => ['net' => $n], $nets));
    }

    /**
     * Binding check for a connection's own calls (pairing_status, token, API, events): while a temporary rule of the
     * connection is live, the caller's address must be inside it. No live rule: nothing to enforce here.
     */
    function connect_qc_check_source(int $connId, string $ip, ?int $now = null): void
    {
        $rules = connect_qc_live_rules($connId, $now);
        if (!$rules) {
            return;
        }
        foreach ($rules as $r) {
            if (connect_qc_rule_admits($r['nets'], $ip)) {
                db()->prepare('UPDATE connect_qc_source_rules SET last_seen_at = NOW() WHERE id = ?')->execute([$r['id']]);
                return;
            }
        }
        throw connect_qc_source_refusal();
    }

    function connect_qc_remove_rules(int $connId): void
    {
        db()->prepare('UPDATE connect_qc_source_rules SET removed_at = NOW() WHERE connection_id = ? AND removed_at IS NULL')->execute([$connId]);
    }

    /**
     * Attempts whose code expired without an exchange failed (spec §6: rule removed, K_B wiped). Old reviews are
     * deleted. Called by the review page and by cron/connect_sync.php (not by qc_exchange, so a late exchange is told
     * code_expired while the rule lasts). @return int attempts failed
     */
    function connect_qc_expire_stale(?int $now = null): int
    {
        $now ??= time();
        $s = db()->prepare("SELECT p.connection_id FROM connect_pairing p JOIN connect_connections c ON c.id = p.connection_id
                            WHERE p.kind = 'qc_responder' AND p.used_at IS NULL AND p.expires_at <= ? AND c.state = 'pending_pairing'");
        $s->execute([$now]);
        $n = 0;
        foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $connId) {
            connect_update((int)$connId, ['state' => 'expired', 'last_error' => 'Quick Connect code expired before the exchange', 'last_error_at' => date('Y-m-d H:i:s')]);
            connect_wipe_keys((int)$connId);
            connect_qc_remove_rules((int)$connId);
            connect_audit('connect.qc.expired', (int)$connId, 'Quick Connect attempt expired: temporary source rule removed, key wiped');
            $n++;
        }
        db()->prepare('DELETE FROM connect_qc_reviews WHERE expires_at < ?')->execute([$now - 86400]);
        return $n;
    }

    // --- POST qc_exchange --------------------------------------------------------------------------------

    /**
     * @param array $req ['method', 'path', 'headers' (lower-case keys), 'body', 'ip']
     * @param int|null $now clock (null: the system time)
     */
    function connect_qc_handle_exchange(array $req, ?int $now = null): array
    {
        $now ??= time();
        // 1. Source layer, before anything is verified or recorded (§5.6, §7.2).
        $token = null;
        if (strlen((string)$req['body']) <= 65536) {
            $body = Json::members(json_decode((string)$req['body'], true));
            $token = is_string($body['exchange'] ?? null) ? $body['exchange'] : null;
        }
        $codeSha = $token !== null ? QC::exchangeCodeSha256($token) : '';
        $grant = null;
        if ($codeSha !== '') {
            $s = db()->prepare("SELECT p.*, r.id AS rule_id, r.nets AS rule_nets, r.expires_at AS rule_expires_at
                                FROM connect_pairing p JOIN connect_qc_source_rules r ON r.pairing_id = p.id
                                WHERE p.kind = 'qc_responder' AND p.code_hash = ? AND r.removed_at IS NULL ORDER BY p.id DESC LIMIT 1");
            $s->execute([$codeSha]);
            $grant = $s->fetch(PDO::FETCH_ASSOC) ?: null;
        }
        if ($grant === null || (int)$grant['rule_expires_at'] <= $now
            || !connect_qc_rule_admits(array_values(array_filter((array)json_decode((string)$grant['rule_nets'], true), 'is_string')), (string)$req['ip'])) {
            throw connect_qc_source_refusal();
        }
        connect_rate_limit('qcx-ip', (string)$req['ip'], 30);
        // 2. The normative verification (SDK), its replay records and our state change in one transaction.
        $data = json_decode((string)$grant['data'], true) ?: [];
        $invJws = (string)($data['invitation'] ?? '');
        $acceptJws = (string)($data['accept'] ?? '');
        $invClaims = Jws::unverifiedPayload($invJws);   // verified when the review was opened
        $connId = (int)$grant['connection_id'];
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $claims = QC::verifyExchange($token, (string)($req['headers']['dpop'] ?? ''), connect_qc_exchange_url(), $invClaims,
                $data['initiator_jwk'] ?? null, $acceptJws, (string)$grant['code_hash'], (int)$grant['expires_at'], connect_installation_id(),
                new ConnectDbReplayStore($now), $now);
            $use = $pdo->prepare('UPDATE connect_pairing SET used_at = NOW() WHERE id = ? AND used_at IS NULL');
            $use->execute([$grant['id']]);
            $c = connect_connection($connId);
            if ($use->rowCount() !== 1 || !$c || $c['state'] !== 'pending_pairing') {
                throw new ConnectError(ConnectError::CODE_USED, 'authorisation code already used', 400);
            }
            $app = Json::members($claims['app']) ?? [];
            connect_require_allowed_peer((string)($app['type'] ?? ''));
            $requestId = Bytes::randomToken(18);
            $th = QC::transcriptFromMessages($invJws, $acceptJws, $token);
            connect_store_peer_key($connId, (array)$data['initiator_jwk']);
            connect_update($connId, [
                'state' => 'awaiting_local_approval', 'peer_connection_id' => (string)$claims['connection_id'],
                'peer_app_type' => mb_substr((string)($app['type'] ?? ''), 0, 40), 'peer_display_name' => mb_substr((string)($app['display_name'] ?? ''), 0, 120),
                'peer_app_version' => mb_substr((string)($app['version'] ?? ''), 0, 40), 'peer_installation_id' => (string)$claims['iss'],
                // §5.6: the initiator's discovery is read from the invitation base when our administrator acts.
                'peer_discovery_url' => mb_substr((string)$invClaims['base'] . CONNECT_DISCOVERY_PATH, 0, 512),
                'request_id' => $requestId, 'request_jti' => (string)$claims['jti'],
                'peer_requested_scopes' => implode(' ', array_values(array_filter((array)($claims['requested_scopes'] ?? []), 'is_string'))),
                'transcript_hash' => $th, 'sas' => QC::sas($th),
            ]);
            $data['proposed_tenants'] = array_slice(array_values(array_filter((array)($claims['proposed_tenants'] ?? []), 'is_array')), 0, 500);
            $pdo->prepare('UPDATE connect_pairing SET data = ? WHERE id = ?')->execute([json_encode($data), $grant['id']]);
            $pdo->prepare('UPDATE connect_qc_source_rules SET observed_source = ?, first_seen_at = COALESCE(first_seen_at, NOW()), last_seen_at = NOW() WHERE id = ?')
                ->execute([mb_substr((string)$req['ip'], 0, 45), $grant['rule_id']]);
            $key = connect_local_key($connId);
            if ($key === null) {
                throw new ConnectError(ConnectError::INVALID_GRANT, 'the attempt has no key', 400);
            }
            $ack = Pairing::buildAck($key, connect_app(), (string)$claims['iss'], $requestId, (string)$claims['jti'], (string)$c['uuid'], $now);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        connect_audit('connect.qc.exchanged', $connId, 'Quick Connect exchange from ' . mb_substr((string)($app['display_name'] ?? ''), 0, 60)
            . ' accepted for administrator review', ['peer_installation' => $claims['iss'], 'observed_source' => $req['ip'], 'sas' => QC::sas($th)]);
        return [202, [], ['status' => 'pending_approval', 'request_id' => $requestId, 'ack' => $ack]];
    }
}
