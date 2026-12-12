<?php
/**
 * Quick Connect (qc-bootstrap/1 + qc-source-binding/1), OPNManager as the INITIATOR (QUICK_CONNECT_SPECIFICATION.md
 * §5): the administrator starts here, approves in the other application's own admin UI (its sign-in and 2FA apply),
 * returns to our callback, and the pairing continues as v1 (SAS, both approvals, poll/result).
 *
 * OPNManager does not act as a Quick Connect responder: it serves no qc_authorize / qc_exchange and does not
 * advertise qc-bootstrap. A peer that wants to start pairing uses a pairing code from OPNManager.
 *
 * @since 3.87.0
 */

require_once __DIR__ . '/pairing.php';

use Agit8or\Connect\{Bytes, ConnectError, Json, Jws, Keys, Pairing, QuickConnect as QC, Tokens};

const CONNECT_QC_CALLBACK_PATH = '/connect_qc_callback.php';

if (!function_exists('connect_qc_start')) {
    /**
     * Start an attempt. Returns the URL to send the administrator's browser to (303).
     *
     * @param string[] $egress our outbound address(es) as the peer will see them (canonical a.b.c.d/32 etc.)
     * @param int[] $offerCustomers customers proposed for mapping
     */
    function connect_qc_start(string $peerBase, array $egress, array $offerCustomers, string $actor, string $sessionId): string
    {
        $peerBase = rtrim(trim($peerBase), '/');
        QC::checkBase($peerBase);
        $ours = connect_base_url();
        QC::checkBase($ours);   // our own public address must be a canonical https origin for the redirect
        $egressEntries = QC::egressEntries(array_values(array_filter(array_map('trim', $egress))));
        $origin = QC::originOf($peerBase);
        $authorize = $peerBase . QC::AUTHORIZE_ENTRY_PATH;
        $peerInstallation = null;
        try {
            $disc = connect_fetch_discovery($peerBase);
            $neg = QC::negotiateExtensions(QC::advertisedExtensions($disc['document'], $disc['url']));
            if (QC::pairingFlow($neg) !== QC::BOOTSTRAP_ID) {
                throw new ConnectError(ConnectError::EXTENSION_NOT_NEGOTIATED, 'that application does not offer Quick Connect: use a pairing code');
            }
            $authorize = (string)($disc['endpoints']['qc_authorize'] ?? $authorize);
            $peerInstallation = (string)$disc['app']['installation_id'];
        } catch (ConnectError $e) {
            if ($e->errorCode === ConnectError::EXTENSION_NOT_NEGOTIATED) {
                throw $e;
            }
            // Usually B's Connect API refuses our source until its administrator authorises the attempt (§5.2):
            // use the conventional entry point and check identity after the callback.
        }
        $uuid = Bytes::uuid4();
        db()->prepare('INSERT INTO connect_connections (uuid, role, flow, state, peer_origin, scopes_requested, created_by)
                       VALUES (?, "initiator", "qc-bootstrap/1", "pending_pairing", ?, ?, ?)')
            ->execute([$uuid, $origin, implode(' ', CONNECT_DEFAULT_REQUEST), $actor]);
        $connId = (int)db()->lastInsertId();
        $key = connect_new_local_key($connId);
        $verifier = QC::generatePkceVerifier();
        $state = QC::generateState();
        [$inv, $claims] = QC::buildInvitation($key, connect_app(), $origin, $uuid, $ours, $ours . CONNECT_QC_CALLBACK_PATH, $egressEntries,
            CONNECT_DEFAULT_REQUEST, QC::pkceChallenge($verifier), QC::generateNonce(), $peerInstallation,
            ['qc-bootstrap' => [1], 'qc-source-binding' => [1]]);
        db()->prepare('INSERT INTO connect_pairing (kind, attempt, state_hash, connection_id, data, created_by, expires_at)
                       VALUES ("qc_initiator", ?, ?, ?, ?, ?, ?)')
            ->execute([$uuid, hash('sha256', $state), $connId, json_encode([
                'invitation' => $inv, 'verifier' => opnmgr_encrypt($verifier), 'session' => hash('sha256', $sessionId),
                'offer' => array_values(array_map('intval', $offerCustomers)), 'peer_base' => $peerBase,
            ]), $actor, (int)$claims['exp']]);
        connect_audit('connect.qc.started', $connId, "Quick Connect to {$origin} started by {$actor}", ['egress' => QC::egressNets($egressEntries)]);
        return QC::authorizationUrl($authorize, $inv, $state);
    }

    /**
     * The browser came back from the peer. Verifies everything, sends the exchange and returns the connection id
     * and SAS; the pairing then continues as v1 (connect_poll / connect_approve).
     *
     * @return array{connection_id:int, sas:string, peer:string}
     */
    function connect_qc_callback(string $requestUri, string $sessionId, string $actor): array
    {
        $q = QC::parseQuery($requestUri);
        $state = (string)($q['state'] ?? '');
        $s = db()->prepare('SELECT * FROM connect_pairing WHERE kind = "qc_initiator" AND state_hash = ? AND used_at IS NULL');
        $s->execute([hash('sha256', $state)]);
        $att = $s->fetch(PDO::FETCH_ASSOC);
        if (!$att) {
            throw new ConnectError(ConnectError::STATE_MISMATCH, 'unknown or already used Quick Connect attempt', 400);
        }
        $data = json_decode((string)$att['data'], true) ?: [];
        // The attempt is bound to the administrator session that started it (§5.4 state).
        if (!hash_equals((string)($data['session'] ?? ''), hash('sha256', $sessionId))) {
            throw new ConnectError(ConnectError::STATE_MISMATCH, 'this attempt was started in another session', 400);
        }
        $connId = (int)$att['connection_id'];
        $claim = db()->prepare('UPDATE connect_pairing SET used_at = NOW() WHERE id = ? AND used_at IS NULL');
        $claim->execute([$att['id']]);
        if ($claim->rowCount() !== 1) {
            throw new ConnectError(ConnectError::STATE_MISMATCH, 'attempt already used', 400);
        }
        try {
            if ((int)$att['expires_at'] < time()) {
                throw new ConnectError(ConnectError::INVITATION_EXPIRED, 'the Quick Connect attempt expired; start again', 400);
            }
            $resp = QC::parseAuthorizationResponse($requestUri, $state);
            $inv = (string)$data['invitation'];
            $invClaims = Jws::unverifiedPayload($inv);   // our own invitation, signed by us
            [$accept, $peerJwk] = QC::verifyAccept($resp['accept'], $invClaims, $inv, $resp['code']);
            $disc = connect_fetch_discovery((string)$data['peer_base']);
            QC::checkDiscoveredIdentity($accept, $disc['document'], $disc['url']);
            $exchangeUrl = (string)($disc['endpoints']['qc_exchange'] ?? '');
            if ($exchangeUrl === '' || connect_origin($exchangeUrl) !== $disc['origin']) {
                throw new ConnectError(ConnectError::DOWNGRADE_DETECTED, 'the peer does not offer qc_exchange', 403);
            }
            $tenants = [];
            if ($data['offer']) {
                $ids = array_map('intval', $data['offer']);
                $cq = db()->prepare('SELECT id, name FROM customers WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')');
                $cq->execute($ids);
                foreach ($cq->fetchAll(PDO::FETCH_ASSOC) as $cu) {
                    $tenants[] = ['id' => connect_tenant_id((int)$cu['id']), 'label' => mb_substr($cu['name'], 0, 200)];
                }
            }
            $key = connect_local_key($connId);
            [$xjws, $xclaims] = QC::buildExchange($key, $invClaims, $accept, $resp['accept'], $resp['code'], (string)opnmgr_decrypt($data['verifier']),
                connect_app(), connect_discovery_url(), CONNECT_DEFAULT_REQUEST, $tenants);
            $http = connect_http('POST', $exchangeUrl, ['Content-Type: application/json', 'DPoP: ' . Tokens::buildDpopProof($key, 'POST', $exchangeUrl)],
                json_encode(['exchange' => $xjws]));
            $body = Json::members(json_decode($http['body'], true) ?: []) ?? [];
            if ($http['status'] !== 202 || !isset($body['ack'], $body['request_id'])) {
                $code = is_string($body['error']['code'] ?? null) ? $body['error']['code'] : ConnectError::TRANSPORT;
                throw new ConnectError($code, 'the other application refused the exchange: ' . ($body['error']['code'] ?? ($http['error'] ?: "HTTP {$http['status']}")), 502);
            }
            [$ack, $ackJwk] = Pairing::verifyAck($body['ack'], connect_installation_id(), (string)$accept['iss'], (string)$xclaims['jti']);
            QC::checkAckKey($ackJwk, $peerJwk);
            $sas = QC::sas(QC::transcriptFromMessages($inv, $resp['accept'], $xjws));
            connect_store_peer_key($connId, $peerJwk);
            $app = Json::members($accept['app']) ?? [];
            connect_update($connId, [
                'state' => 'awaiting_peer_approval', 'peer_connection_id' => (string)$ack['connection_id'],
                'peer_app_type' => mb_substr((string)($disc['app']['type'] ?? ''), 0, 40), 'peer_display_name' => mb_substr((string)($app['display_name'] ?? ''), 0, 120),
                'peer_app_version' => mb_substr((string)($disc['app']['version'] ?? ''), 0, 40), 'peer_installation_id' => (string)$accept['iss'],
                'peer_origin' => $disc['origin'], 'peer_discovery_url' => $disc['url'], 'peer_endpoints' => json_encode($disc['endpoints']),
                'peer_events' => json_encode(array_values(array_filter((array)($disc['document']['events'] ?? []), 'is_string'))),
                'negotiated_extensions' => json_encode(connect_negotiate($disc['document']) ?: new \stdClass()),
                'request_id' => mb_substr((string)$body['request_id'], 0, 64), 'request_jti' => (string)$xclaims['jti'], 'sas' => $sas,
            ]);
        } catch (Throwable $e) {
            connect_update($connId, ['state' => 'rejected', 'last_error' => mb_substr($e->getMessage(), 0, 255), 'last_error_at' => date('Y-m-d H:i:s')]);
            connect_wipe_keys($connId);
            connect_audit('connect.qc.failed', $connId, 'Quick Connect failed: ' . ($e instanceof ConnectError ? $e->errorCode : 'error'));
            throw $e;
        }
        connect_audit('connect.qc.exchanged', $connId, "Quick Connect exchange accepted by {$disc['app']['display_name']}; SAS shown to {$actor}", ['sas' => $sas]);
        return ['connection_id' => $connId, 'sas' => $sas, 'peer' => (string)($app['display_name'] ?? '')];
    }
}
