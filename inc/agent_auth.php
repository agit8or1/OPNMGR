<?php
require_once __DIR__ . '/server_identity.php';
/**
 * OPNMGR Agent Authentication
 *
 * Single place where agent-originated HTTP requests are authenticated. Every
 * agent-facing endpoint must call authenticateAgentRequest() instead of
 * hand-rolling its own hardware_id comparison.
 *
 * Credentials, weakest to strongest:
 *
 *   1. hardware_id  - a device fingerprint (md5 of hostid/SMBIOS UUID/WAN MAC).
 *                     It is an IDENTIFIER, not a secret: anyone who can observe
 *                     the firewall's MAC can derive it. Historically it was the
 *                     only credential, which is why 2 and 3 exist.
 *   2. api_key      - a 256-bit server-issued bearer secret, provisioned to the
 *                     agent on check-in and pinned once first presented.
 *   3. HMAC-SHA256  - per-request signature over method/path/timestamp/nonce/
 *                     body-hash using the firewall's api_secret. Defeats replay
 *                     and bearer-token theft.
 *
 * Backward compatibility is the hard constraint: an installed fleet must not
 * stop checking in when the server is upgraded. The upgrade is therefore
 * per-firewall and self-closing:
 *
 *   - A firewall with no api_key has one generated and handed back in the
 *     check-in response. Until the agent presents it, hardware_id alone still
 *     authenticates (exactly the pre-upgrade behaviour - no regression).
 *   - The first time the agent presents the correct api_key we set
 *     api_key_confirmed = 1. From that moment authentication FAILS CLOSED for
 *     that firewall: the key is mandatory and a downgrade is rejected.
 *   - The same ratchet applies to signatures via agent_signing_supported.
 *
 * Since 3.85.0 require_signed is the default, and a missing, invalid or
 * unacknowledged agent_auth_mode enforces it (inc/agent_auth_policy.php).
 * Under require_signed an unsigned request is accepted only (a) from a
 * firewall holding an unexpired, administrator-granted legacy exemption, or
 * (b) as an enrolment check-in while the enrolment window is open, and then
 * the response carries nothing but the agent's credentials.
 *
 * @since 3.12.0
 */

require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/agent_auth_policy.php';

// Failure reasons are internal-only. Endpoints return a generic message.
if (!defined('AGENT_AUTH_GENERIC_ERROR')) {
    define('AGENT_AUTH_GENERIC_ERROR', 'Authentication failed');
}

if (!function_exists('agent_raw_body')) {
    /**
     * Raw request body, read once and cached.
     *
     * Signature verification hashes the exact bytes received, so the body must
     * not be re-read (or re-encoded) between verification and use.
     */
    function agent_raw_body(): string {
        static $body = null;
        if ($body === null) {
            $body = file_get_contents('php://input');
            if ($body === false) {
                $body = '';
            }
        }
        return $body;
    }
}

if (!function_exists('agent_auth_setting')) {
    /**
     * Read a setting from the settings table with a fallback default.
     */
    function agent_auth_setting(string $name, string $default): string {
        static $cache = null;
        if ($cache === null) {
            $cache = [];
            try {
                $cache = db()->query('SELECT `name`,`value` FROM settings')
                             ->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
            } catch (Throwable $e) {
                error_log('OPNMGR: could not load settings for agent auth: ' . $e->getMessage());
            }
        }
        $value = $cache[$name] ?? '';
        return ($value === '' || $value === null) ? $default : (string)$value;
    }
}

if (!function_exists('agent_auth_mode')) {
    /**
     * Current fleet-wide signing policy.
     *
     * compatibility  - signatures verified when present, never required
     * prefer_signed  - as above, but required once an agent has proven it can sign
     * require_signed - required from every agent, no exceptions
     */
    function agent_auth_mode(): string {
        // Missing, empty, unknown, unacknowledged or unreadable: require_signed.
        // Before 3.85.0 every one of those fell back to compatibility.
        return agent_auth_policy()['mode'];
    }
}

if (!function_exists('agent_setting_int')) {
    /** Integer setting with bounds; the default on a missing row or read error. */
    function agent_setting_int(string $name, int $default, int $min, int $max): int {
        try {
            $stmt = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $stmt->execute([$name]);
            $v = $stmt->fetchColumn();
            if ($v === false || !is_numeric($v)) {
                return $default;
            }
            return max($min, min($max, (int)$v));
        } catch (Throwable $e) {
            return $default;
        }
    }
}

if (!function_exists('agent_hardware_id_is_legacy_installer')) {
    /**
     * Is this the identity the retired shell installer registered?
     *
     * simple_enroll.sh reported "mac-" plus the firewall's first MAC address:
     * public, guessable, and never presented by a real agent (the OPNsense
     * plugin and the pfSense agent both report 32 hex characters). Such an
     * identity may neither claim a firewall nor be handed credentials.
     */
    function agent_hardware_id_is_legacy_installer(?string $hardwareId): bool {
        return $hardwareId !== null && stripos($hardwareId, 'mac-') === 0;
    }
}

if (!function_exists('agent_first_claim_allowed')) {
    /**
     * May an agent bind its hardware_id to this (unbound) firewall now?
     *
     * Only while an enrolment token redeemed for this firewall is fresh.
     * Setting agent_claim_window_hours = 0 disables the check (legacy
     * trust-on-first-use) for operators who add firewalls by hand.
     *
     * @since 3.80.1
     */
    function agent_first_claim_allowed(int $firewallId, ?string $hardwareId = null): bool {
        $hours = agent_setting_int('agent_claim_window_hours', 24, 0, 720);
        if ($hours === 0) {
            return true;
        }
        try {
            $stmt = db()->prepare(
                'SELECT hardware_id FROM enrollment_tokens
                  WHERE firewall_id = ? AND used = 1 AND used_at IS NOT NULL
                    AND used_at > DATE_SUB(NOW(), INTERVAL ? HOUR)'
            );
            $stmt->execute([$firewallId, $hours]);
            $rows = $stmt->fetchAll(PDO::FETCH_COLUMN);
            if (!$rows) {
                return false;
            }
            // When the installer reported the device's hardware_id while
            // redeeming the token, only that device may claim. Before 3.81.3
            // any hardware_id was accepted for the whole window, so whoever
            // checked in first (knowing only the sequential firewall id) won.
            foreach ($rows as $tokenHw) {
                $tokenHw = (string)$tokenHw;
                // A token redeemed by the retired installer (api/enroll.php)
                // recorded a MAC-derived id: it grants no claim, even inside
                // the window.
                if (agent_hardware_id_is_legacy_installer($tokenHw) || agent_hardware_id_is_legacy_installer($hardwareId)) {
                    continue;
                }
                if ($tokenHw === '' || ($hardwareId !== null && hash_equals($tokenHw, $hardwareId))) {
                    return true;
                }
            }
            return false;
        } catch (Throwable $e) {
            error_log('OPNMGR: could not check enrolment claim window: ' . $e->getMessage());
            return false;
        }
    }
}

if (!function_exists('agent_enrolment_proof_hash')) {
    /**
     * The enrolment proof this firewall's latest redeemed token registered.
     *
     * Agent 1.9.5 sends the SHA-256 of a random secret with its enrolment
     * (agent_enroll.php stores it on the token, migration 0069). Older agents and
     * the pfSense agent send none, and their tokens hold NULL.
     *
     * @return string|null 64 hex, or null when the latest redeemed token carries
     *                     no proof (or migration 0069 has not run, so none was
     *                     ever stored). Throws on any other database error: the
     *                     caller fails closed.
     * @since agent 1.9.5
     */
    function agent_enrolment_proof_hash(int $firewallId): ?string {
        try {
            $stmt = db()->prepare(
                'SELECT claim_proof_sha256 FROM enrollment_tokens
                  WHERE firewall_id = ? AND used = 1 AND used_at IS NOT NULL
                  ORDER BY used_at DESC, id DESC LIMIT 1'
            );
            $stmt->execute([$firewallId]);
        } catch (PDOException $e) {
            if ($e->getCode() === '42S22') {
                return null;
            }
            throw $e;
        }
        $hash = $stmt->fetchColumn();
        return (is_string($hash) && preg_match('/^[0-9a-f]{64}$/', $hash)) ? $hash : null;
    }
}

if (!function_exists('agent_enrolment_proof_check')) {
    /**
     * Bind the first credential claim to the enrolment token (agent 1.9.5+).
     *
     * The hardware id is derived from the device, not a secret. Before this an
     * agent that knew it could, inside the enrolment window, check in before the
     * real agent and be handed the firewall's API key and signing secret. When
     * the token this firewall was last enrolled with registered a proof, a
     * request that does not present this firewall's API key (current or pending)
     * must present the proof, for as long as the key is unconfirmed. Once the
     * agent has used its key the proof is never asked for again.
     *
     * Tokens redeemed without a proof (agents 1.9.4 and older, pfSense 1.0.x,
     * and every enrolment before migration 0069) keep the previous behaviour.
     *
     * Does not return on failure (agent_auth_fail()).
     */
    function agent_enrolment_proof_check(array $firewall, array $input, string $apiKey): void {
        if ((int)($firewall['api_key_confirmed'] ?? 0) === 1) {
            return;
        }
        $firewallId = (int)$firewall['id'];
        if ($apiKey !== '') {
            foreach (['agent_api_key', 'agent_api_key_pending'] as $col) {
                $held = opnmgr_decrypt($firewall[$col] ?? null) ?? '';
                if ($held !== '' && hash_equals($held, $apiKey)) {
                    return;
                }
            }
        }
        try {
            $hash = agent_enrolment_proof_hash($firewallId);
        } catch (Throwable $e) {
            error_log('OPNMGR: could not read the enrolment proof: ' . $e->getMessage());
            agent_auth_fail(503, 'enrolment_proof_unavailable', $firewallId);
        }
        if ($hash === null) {
            return;
        }
        $proof = strtolower(trim((string)($input['enrolment_proof'] ?? '')));
        if ($proof === '') {
            agent_auth_fail(401, 'enrolment_proof_missing', $firewallId, [
                'hint' => 'This firewall was enrolled by an agent that registered an enrolment proof; only that agent can collect its credentials',
            ]);
        }
        if (!preg_match('/^[0-9a-f]{64}$/', $proof) || !hash_equals($hash, hash('sha256', $proof))) {
            agent_auth_fail(401, 'enrolment_proof_mismatch', $firewallId);
        }
    }
}

if (!function_exists('agent_reissue_window_open')) {
    /**
     * Whether an issued-but-unadopted credential may still be re-sent.
     * Same window as the first claim; 0 means no limit.
     *
     * @since 3.80.1
     */
    function agent_reissue_window_open(array $firewall): bool {
        $hours = agent_setting_int('agent_claim_window_hours', 24, 0, 720);
        if ($hours === 0) {
            return true;
        }
        $issued = strtotime((string)($firewall['api_key_issued_at'] ?? ''));
        return $issued !== false && $issued > time() - $hours * 3600;
    }
}

if (!function_exists('agent_auth_fail')) {
    /**
     * Reject an agent request.
     *
     * Records the real reason server-side (audit log + error log) but returns a
     * deliberately uninformative body so a prober cannot distinguish "unknown
     * firewall" from "bad key" from "stale timestamp".
     *
     * @param int         $status      HTTP status (401 credentials, 403 identity)
     * @param string      $reason      Internal reason code
     * @param int|null    $firewallId  Claimed firewall, if any
     * @param array       $meta        Extra non-secret context for the audit row
     */
    function agent_auth_fail(int $status, string $reason, ?int $firewallId = null, array $meta = []): never {
        // Path only: legacy reinstall commands carried api_key in the query
        // string, and the log must never hold a credential.
        $path = parse_url((string)($_SERVER['REQUEST_URI'] ?? '-'), PHP_URL_PATH) ?: '-';
        $reason = preg_replace('/[^a-z0-9_]/', '', strtolower($reason));
        error_log(sprintf(
            'OPNMGR agent auth REJECTED: reason=%s firewall_id=%s ip=%s path=%s',
            $reason,
            $firewallId ?? 'unknown',
            audit_client_ip() ?? 'cli',
            $path
        ));

        if ($firewallId !== null) {
            try {
                db()->prepare(
                    'UPDATE firewalls
                        SET agent_auth_failures = agent_auth_failures + 1,
                            agent_last_auth_failure_at = NOW()
                      WHERE id = ?'
                )->execute([$firewallId]);
            } catch (Throwable $e) {
                error_log('OPNMGR: could not record agent auth failure: ' . $e->getMessage());
            }
        }

        audit_log_agent('agent.auth.failed', $firewallId, [
            'success'  => false,
            'message'  => 'Agent authentication rejected: ' . $reason,
            'metadata' => array_merge($meta, ['reason' => $reason, 'status' => $status]),
        ]);

        http_response_code($status);
        header('Content-Type: application/json');
        echo json_encode(['success' => false, 'message' => AGENT_AUTH_GENERIC_ERROR]);
        exit;
    }
}

if (!function_exists('agent_verify_signature')) {
    /**
     * Verify an HMAC-SHA256 request signature.
     *
     * Canonical string (newline separated):
     *   METHOD \n PATH \n TIMESTAMP \n NONCE \n sha256hex(raw body)
     *
     * @param array       $firewall   Firewall row (api_secret already decrypted)
     * @param string      $secret     Plaintext signing secret
     * @param string|null $bodySha256 Hash to use instead of sha256(raw body).
     *                    multipart/form-data never reaches php://input, so an
     *                    upload endpoint passes sha256 of the uploaded file,
     *                    which is what the agent signs for an upload.
     * @return array{present:bool, valid:bool, reason:string, skew:int|null}
     */
    function agent_verify_signature(array $firewall, string $secret, ?string $bodySha256 = null): array {
        $timestamp = $_SERVER['HTTP_X_OPNMGR_TIMESTAMP'] ?? '';
        $nonce     = $_SERVER['HTTP_X_OPNMGR_NONCE'] ?? '';
        $signature = $_SERVER['HTTP_X_OPNMGR_SIGNATURE'] ?? '';

        if ($timestamp === '' && $nonce === '' && $signature === '') {
            return ['present' => false, 'valid' => false, 'reason' => 'absent', 'skew' => null];
        }
        if ($timestamp === '' || $nonce === '' || $signature === '') {
            return ['present' => true, 'valid' => false, 'reason' => 'incomplete_signature_headers', 'skew' => null];
        }
        if ($secret === '') {
            return ['present' => true, 'valid' => false, 'reason' => 'no_signing_secret_provisioned', 'skew' => null];
        }

        // --- freshness ------------------------------------------------------
        if (!ctype_digit(ltrim($timestamp, '-'))) {
            return ['present' => true, 'valid' => false, 'reason' => 'malformed_timestamp', 'skew' => null];
        }
        $window = (int)agent_auth_setting('agent_signature_window', '300');
        $window = ($window >= 30 && $window <= 3600) ? $window : 300;
        $skew   = time() - (int)$timestamp;

        if (abs($skew) > $window) {
            return ['present' => true, 'valid' => false, 'reason' => 'stale_timestamp', 'skew' => $skew];
        }

        // --- nonce format ---------------------------------------------------
        if (strlen($nonce) < 8 || strlen($nonce) > 128 || !preg_match('/^[A-Za-z0-9_\-]+$/', $nonce)) {
            return ['present' => true, 'valid' => false, 'reason' => 'malformed_nonce', 'skew' => $skew];
        }

        // --- signature ------------------------------------------------------
        // Use the URL path only; query strings are not part of agent requests
        // and including them would break behind path-rewriting proxies.
        $path   = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
        $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'POST');

        $canonical = implode("\n", [
            $method,
            $path,
            $timestamp,
            $nonce,
            ($bodySha256 !== null && preg_match('/^[0-9a-f]{64}$/', $bodySha256)) ? $bodySha256 : hash('sha256', agent_raw_body()),
        ]);

        $expected = hash_hmac('sha256', $canonical, $secret);

        if (!hash_equals($expected, strtolower(trim($signature)))) {
            return ['present' => true, 'valid' => false, 'reason' => 'signature_mismatch', 'skew' => $skew];
        }

        // --- replay ---------------------------------------------------------
        // Insert first, then check: the UNIQUE (firewall_id, nonce) constraint
        // makes this atomic, so two concurrent replays cannot both pass.
        try {
            $insert = db()->prepare(
                'INSERT IGNORE INTO agent_request_nonces (firewall_id, nonce) VALUES (?, ?)'
            );
            $insert->execute([(int)$firewall['id'], $nonce]);
            if ($insert->rowCount() === 0) {
                return ['present' => true, 'valid' => false, 'reason' => 'nonce_replay', 'skew' => $skew];
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: nonce store unavailable, rejecting signed request: ' . $e->getMessage());
            return ['present' => true, 'valid' => false, 'reason' => 'nonce_store_unavailable', 'skew' => $skew];
        }

        agent_prune_nonces($window);

        return ['present' => true, 'valid' => true, 'reason' => 'ok', 'skew' => $skew];
    }
}

if (!function_exists('agent_prune_nonces')) {
    /**
     * Drop nonces older than twice the signature window.
     *
     * Sampled rather than run on every request: the table only needs to retain
     * entries for as long as a signature could still be considered fresh.
     */
    function agent_prune_nonces(int $window): void {
        if (random_int(1, 50) !== 1) {
            return;
        }
        try {
            db()->prepare('DELETE FROM agent_request_nonces WHERE seen_at < (NOW() - INTERVAL ? SECOND)')
                ->execute([max(120, $window * 2)]);
        } catch (Throwable $e) {
            error_log('OPNMGR: nonce prune failed: ' . $e->getMessage());
        }
    }
}

if (!function_exists('authenticateAgentRequest')) {
    /**
     * Authenticate an agent-originated request, or terminate it.
     *
     * On success returns the firewall row with two extra keys:
     *   _auth  => ['signed' => bool, 'api_key_used' => bool, 'mode' => string]
     *   _issue => credentials to hand back to the agent (see
     *             agent_credentials_payload()), or an empty array
     *
     * On failure this function does not return: it emits a generic JSON error
     * and exits.
     *
     * @param array $input Decoded request body (JSON or form fields)
     * @param array $opts  'require_signature' => bool to force signing for this
     *                     endpoint regardless of fleet mode or exemption
     *                     'allow_enrolment'   => bool: under require_signed, an
     *                     unsigned enrolment check-in may receive credentials
     *                     (agent_checkin.php only; the caller must then return
     *                     nothing else - see _auth['enrolment_only'])
     *                     'body_sha256'       => hex hash the signature covers
     *                     instead of the raw body (multipart uploads)
     * @return array Firewall row
     */
    function authenticateAgentRequest(array $input, array $opts = []): array {
        $firewallId  = (int)($input['firewall_id'] ?? 0);
        $hardwareId  = trim((string)($input['hardware_id'] ?? ''));
        $apiKey      = trim((string)($input['api_key'] ?? ''));

        // Bearer header is accepted as an alternative to a body field so that
        // GET endpoints do not have to put the key in a query string (where it
        // would end up in access logs).
        if ($apiKey === '' && !empty($_SERVER['HTTP_X_OPNMGR_API_KEY'])) {
            $apiKey = trim($_SERVER['HTTP_X_OPNMGR_API_KEY']);
        }

        // --- resolve identity ------------------------------------------------
        if ($firewallId === 0 && $hardwareId !== '') {
            try {
                $lookup = db()->prepare('SELECT id FROM firewalls WHERE hardware_id = ?');
                $lookup->execute([$hardwareId]);
                $row = $lookup->fetch(PDO::FETCH_ASSOC);
                if ($row) {
                    $firewallId = (int)$row['id'];
                }
            } catch (Throwable $e) {
                error_log('OPNMGR: firewall lookup by hardware_id failed: ' . $e->getMessage());
            }
        }

        if ($firewallId === 0 || $hardwareId === '') {
            agent_auth_fail(401, 'missing_identity', $firewallId ?: null);
        }

        $firewall = agent_auth_load_firewall($firewallId);

        if (!$firewall) {
            agent_auth_fail(403, 'unknown_firewall', $firewallId);
        }

        $policy       = agent_auth_policy();
        $mode         = $policy['mode'];
        $forced       = (bool)($opts['require_signature'] ?? false);
        $allowEnrol   = (bool)($opts['allow_enrolment'] ?? false);
        $mandatory    = $forced || $mode === 'require_signed';
        $exempt       = !$forced && agent_auth_legacy_exempt($firewall);
        $signedBefore = (int)($firewall['agent_signing_supported'] ?? 0) === 1;
        $justBound    = false;

        // --- hardware_id -----------------------------------------------------
        // A firewall with no stored hardware_id is claimed by the first agent to
        // present one; thereafter it is pinned.
        //
        // Before 3.80.1 that claim was open to anyone who could guess a
        // firewall id (they are sequential): the claimant was then handed the
        // api_key and signing secret below. hardware_id is not a secret and
        // the agent derives its own, so it cannot be matched against the
        // installer's. Instead the claim is tied to the single-use enrolment
        // token: it is accepted only while a token redeemed for *this*
        // firewall is fresh (agent_claim_window_hours, default 24).
        $storedHardwareId = (string)($firewall['hardware_id'] ?? '');
        if (agent_hardware_id_is_legacy_installer($hardwareId)
            && (opnmgr_decrypt($firewall['agent_api_key'] ?? null) ?? '') === '') {
            // The retired shell installer's MAC-derived id, on a firewall that
            // has never been given credentials: no real agent reports it, so
            // whoever presents it may neither claim this firewall nor collect
            // its API key and signing secret, in any mode or claim window.
            // Re-enrol with the agent plugin's key.
            agent_auth_fail(403, 'legacy_installer_identity', $firewallId, [
                'hint' => 'Issue an enrolment key for this firewall and enrol it with the agent plugin',
            ]);
        }
        // Before anything is bound or issued: an agent whose enrolment registered
        // a proof must present it until it holds its key.
        agent_enrolment_proof_check($firewall, $input, $apiKey);
        if ($storedHardwareId === '' && !agent_first_claim_allowed($firewallId, $hardwareId)) {
            agent_auth_fail(403, 'hardware_id_unclaimed', $firewallId, [
                'hint' => 'Issue an enrolment token for this firewall and re-run the installer',
            ]);
        }
        if ($storedHardwareId === '') {
            try {
                $bind = db()->prepare('UPDATE firewalls SET hardware_id = ? WHERE id = ? AND (hardware_id IS NULL OR hardware_id = "")');
                $bind->execute([$hardwareId, $firewallId]);
                if ($bind->rowCount() !== 1) {
                    // Another agent claimed this firewall between our read and
                    // this write; only the stored value counts.
                    $re = db()->prepare('SELECT hardware_id FROM firewalls WHERE id = ?');
                    $re->execute([$firewallId]);
                    if (!hash_equals((string)$re->fetchColumn(), $hardwareId)) {
                        agent_auth_fail(403, 'hardware_id_mismatch', $firewallId);
                    }
                }
                $firewall['hardware_id'] = $hardwareId;
                $justBound = true;
                audit_log_agent('agent.hardware_id.bound', $firewallId, [
                    'message' => 'hardware_id bound to firewall on first check-in',
                ]);
            } catch (Throwable $e) {
                error_log('OPNMGR: could not bind hardware_id: ' . $e->getMessage());
            }
        } elseif (!hash_equals($storedHardwareId, $hardwareId)) {
            agent_auth_fail(403, 'hardware_id_mismatch', $firewallId);
        }

        // --- api_key ---------------------------------------------------------
        $storedKey     = opnmgr_decrypt($firewall['agent_api_key'] ?? null) ?? '';
        $pendingKey    = opnmgr_decrypt($firewall['agent_api_key_pending'] ?? null) ?? '';
        $pendingSecret = opnmgr_decrypt($firewall['agent_api_secret_pending'] ?? null) ?? '';
        $keyConfirmed  = (int)($firewall['api_key_confirmed'] ?? 0) === 1;
        $issue         = [];
        $apiKeyUsed    = false;
        $usedPending   = false;
        $enrolment     = false;   // this request is a credential bootstrap

        if ($storedKey === '') {
            // No credential yet. Under a mandatory-signature policy an unsigned
            // agent may only be provisioned on the enrolment check-in, while
            // its enrolment window is open - otherwise anyone who learned a
            // legacy firewall's hardware_id could collect its signing secret.
            if ($mandatory && !$exempt
                && !($allowEnrol && ($justBound || agent_first_claim_allowed($firewallId, $hardwareId)))) {
                agent_auth_fail(401, 'signature_required_unprovisioned', $firewallId, [
                    'mode' => $mode,
                    'hint' => 'Re-enrol the firewall or grant a legacy exemption on Agent authentication',
                ]);
            }
            $storedKey = opnmgr_random_secret(32);
            $newSecret = opnmgr_random_secret(32);
            try {
                db()->prepare(
                    'UPDATE firewalls
                        SET agent_api_key = ?, agent_api_secret = ?,
                            api_key_issued_at = NOW(), api_key_confirmed = 0
                      WHERE id = ?'
                )->execute([opnmgr_encrypt($storedKey), opnmgr_encrypt($newSecret), $firewallId]);

                $firewall['agent_api_secret'] = opnmgr_encrypt($newSecret);
                $firewall['api_key_issued_at'] = date('Y-m-d H:i:s');
                $issue = ['api_key' => $storedKey, 'api_secret' => $newSecret];
                $enrolment = true;

                audit_log_agent('agent.credentials.provisioned', $firewallId, [
                    'message' => 'API key and signing secret provisioned to agent',
                ]);
            } catch (Throwable $e) {
                error_log('OPNMGR: could not provision agent credentials: ' . $e->getMessage());
                if ($mandatory && !$exempt) {
                    // Nothing to sign with and nothing to hand over: the
                    // enrolment cannot proceed. Say why (server-side) rather
                    // than reporting a missing signature.
                    agent_auth_fail(503, 'credential_provisioning_failed', $firewallId);
                }
                $storedKey = '';
            }
        } elseif ($apiKey !== '' && hash_equals($storedKey, $apiKey)) {
            $apiKeyUsed = true;
            if (!$keyConfirmed) {
                // Ratchet: from now on this firewall must present its key.
                try {
                    db()->prepare('UPDATE firewalls SET api_key_confirmed = 1 WHERE id = ?')
                        ->execute([$firewallId]);
                    $keyConfirmed = true;
                    audit_log_agent('agent.credentials.confirmed', $firewallId, [
                        'message' => 'Agent presented its API key; key authentication is now mandatory for this firewall',
                    ]);
                } catch (Throwable $e) {
                    error_log('OPNMGR: could not confirm api_key: ' . $e->getMessage());
                }
            }
        } elseif ($apiKey !== '' && $pendingKey !== '' && hash_equals($pendingKey, $apiKey)) {
            // The agent has adopted rotated credentials.
            $apiKeyUsed  = true;
            $usedPending = true;
        } elseif ($keyConfirmed) {
            // Key is mandatory for this firewall and was absent or wrong.
            agent_auth_fail(401, $apiKey === '' ? 'api_key_missing' : 'api_key_mismatch', $firewallId);
        } elseif (agent_reissue_window_open($firewall)) {
            // Key issued but not yet adopted by the agent. Re-issue it so an
            // agent that lost its config file can recover - but only for a
            // bounded time after issue. Past that, the request still
            // authenticates on hardware_id (old agents never adopt a key),
            // it just stops being handed the secret: otherwise anyone who
            // learned a hardware_id could collect the signing secret forever.
            $issue = ['api_key' => $storedKey, 'api_secret' => opnmgr_decrypt($firewall['agent_api_secret'] ?? null) ?? ''];
            $enrolment = true;
        }

        // --- signature -------------------------------------------------------
        $secret      = opnmgr_decrypt($firewall['agent_api_secret'] ?? null) ?? '';
        $bodyHash    = isset($opts['body_sha256']) ? (string)$opts['body_sha256'] : null;
        $sig         = agent_verify_signature($firewall, $secret, $bodyHash);
        $sigPending  = false;
        if ($sig['present'] && !$sig['valid'] && $sig['reason'] === 'signature_mismatch' && $pendingSecret !== '') {
            // Mid-rotation: the agent may already sign with the new secret.
            // A mismatch returns before the nonce is stored, so trying the
            // second secret cannot consume or replay anything.
            $alt = agent_verify_signature($firewall, $pendingSecret, $bodyHash);
            if ($alt['valid']) {
                $sig = $alt;
                $sigPending = true;
            }
        }

        $signatureRequired = $mandatory || ($mode === 'prefer_signed' && $signedBefore);

        if ($sig['present'] && !$sig['valid']) {
            // A present-but-invalid signature is always fatal, in every mode
            // and whatever exemption is held. Downgrading to unsigned on a bad
            // signature would make signing worthless.
            agent_auth_fail(401, 'signature_' . $sig['reason'], $firewallId, ['skew' => $sig['skew']]);
        }

        $legacyAccepted = false;
        $enrolmentOnly  = false;
        if (!$sig['present'] && $signatureRequired) {
            if ($exempt) {
                $legacyAccepted = true;
            } elseif ($enrolment && $allowEnrol && !$signedBefore && !$keyConfirmed && !empty($issue)) {
                $enrolmentOnly = true;
            } else {
                agent_auth_fail(401, 'signature_required', $firewallId, ['mode' => $mode]);
            }
        }

        if ($sig['valid']) {
            try {
                db()->prepare(
                    'UPDATE firewalls
                        SET agent_signing_supported = 1,
                            agent_last_signed_at = NOW(),
                            agent_clock_skew_seconds = ?
                      WHERE id = ?'
                )->execute([$sig['skew'], $firewallId]);
            } catch (Throwable $e) {
                error_log('OPNMGR: could not record signed request: ' . $e->getMessage());
            }
        }

        // --- key rotation ----------------------------------------------------
        $rotated = false;
        if ($pendingKey !== '') {
            $adopted = $sigPending || ($usedPending && !$sig['present']);
            if ($adopted) {
                try {
                    $promote = db()->prepare(
                        'UPDATE firewalls
                            SET agent_api_key = agent_api_key_pending,
                                agent_api_secret = agent_api_secret_pending,
                                agent_api_key_pending = NULL, agent_api_secret_pending = NULL,
                                agent_credentials_rotation_requested_at = NULL,
                                agent_credentials_rotated_at = NOW(),
                                api_key_issued_at = NOW(), api_key_confirmed = 1
                          WHERE id = ? AND agent_api_key_pending IS NOT NULL'
                    );
                    $promote->execute([$firewallId]);
                    $rotated = $promote->rowCount() === 1;
                    if ($rotated) {
                        $keyConfirmed = true;
                        audit_log_agent('agent.credentials.rotated', $firewallId, [
                            'message' => 'Agent adopted rotated credentials; the previous API key and signing secret no longer authenticate',
                        ]);
                    }
                } catch (Throwable $e) {
                    error_log('OPNMGR: could not promote rotated credentials: ' . $e->getMessage());
                }
            } elseif ($sig['valid'] || ($apiKeyUsed && ($legacyAccepted || !$signatureRequired))) {
                // Strongly authenticated with the current pair: hand over the
                // new one (again, until the agent is seen using it).
                $issue = ['api_key' => $pendingKey, 'api_secret' => $pendingSecret, 'rotation' => true];
            }
        }

        // --- success ---------------------------------------------------------
        if ((int)($firewall['agent_auth_failures'] ?? 0) !== 0) {
            try {
                db()->prepare('UPDATE firewalls SET agent_auth_failures = 0 WHERE id = ?')
                    ->execute([$firewallId]);
            } catch (Throwable $e) {
                // Non-fatal.
            }
        }

        $firewall['_auth'] = [
            'signed'         => $sig['valid'],
            'api_key_used'   => $apiKeyUsed,
            'confirmed'      => $keyConfirmed,
            'mode'           => $mode,
            'legacy_exempt'  => $legacyAccepted,
            'enrolment_only' => $enrolmentOnly,
            'rotated'        => $rotated,
        ];
        $firewall['_issue'] = $issue;

        // Never hand credentials back to callers that might log the row.
        unset($firewall['agent_api_key'], $firewall['agent_api_key_pending'], $firewall['agent_api_secret_pending']);

        return $firewall;
    }
}

if (!function_exists('agent_auth_load_firewall')) {
    /**
     * The firewall row authentication needs, or null. Does not return for a firewall whose agent access is disabled.
     *
     * Falls back to the pre-3.85.0 column list if migration 0037 has not run
     * yet (files deployed before migrate.php), so a deploy cannot refuse the
     * fleet; without the new columns there are simply no exemptions or
     * rotations.
     */
    function agent_auth_load_firewall(int $firewallId): ?array {
        $base = 'id, hostname, hardware_id, agent_api_key, agent_api_secret,
                 api_key_confirmed, api_key_issued_at, agent_signing_supported, agent_auth_failures';
        // Newest column list first; each fallback serves a database a migration behind (0095: agent_disabled_at,
        // 0037: exemptions and rotations).
        $lists = [
            "{$base}, agent_auth_legacy_until, agent_api_key_pending, agent_api_secret_pending, agent_disabled_at",
            "{$base}, agent_auth_legacy_until, agent_api_key_pending, agent_api_secret_pending",
            $base,
        ];
        $stmt = null;
        foreach ($lists as $i => $cols) {
            try {
                $stmt = db()->prepare("SELECT {$cols} FROM firewalls WHERE id = ?");
                $stmt->execute([$firewallId]);
                break;
            } catch (Throwable $e) {
                if ($i === count($lists) - 1) {
                    error_log('OPNMGR: agent auth database error: ' . $e->getMessage());
                    agent_auth_fail(503, 'database_error', $firewallId);
                }
            }
        }
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        // Agent access disabled (customer offboarding, inc/offboarding.php): refused before anything is bound, issued or
        // read, so a disconnected agent can neither fetch nor replay queued work, nor collect new credentials.
        if ($row && !empty($row['agent_disabled_at'])) {
            agent_auth_fail(403, 'agent_disabled', $firewallId);
        }
        return $row ?: null;
    }
}

if (!function_exists('agent_credentials_payload')) {
    /**
     * Credentials block to merge into an agent response.
     *
     * Only ever returned over the authenticated check-in channel, and only
     * while the agent has not yet adopted its key.
     *
     * @param array $firewall Result of authenticateAgentRequest()
     */
    function agent_credentials_payload(array $firewall): array {
        if (empty($firewall['_issue']['api_key'])) {
            return [];
        }
        return [
            'agent_credentials' => [
                'api_key'      => $firewall['_issue']['api_key'],
                'api_secret'   => $firewall['_issue']['api_secret'] ?? '',
                'signing'      => [
                    'algorithm' => 'HMAC-SHA256',
                    'headers'   => ['X-OPNMGR-Timestamp', 'X-OPNMGR-Nonce', 'X-OPNMGR-Signature'],
                    'canonical' => 'METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256HEX(BODY)',
                ],
                'rotation'     => !empty($firewall['_issue']['rotation']),
                'instructions' => 'Store these values, replacing any held, send api_key with every request and sign every request with api_secret.',
            ],
        ];
    }
}

if (!function_exists('agent_auth_policy_payload')) {
    /** What the server expects of this agent, for the check-in response. */
    function agent_auth_policy_payload(array $firewall): array {
        $mode = agent_auth_mode();
        $w = (int)agent_auth_setting('agent_signature_window', '300');
        return [
            'mode'               => $mode,
            'signature_window'   => ($w >= 30 && $w <= 3600) ? $w : 300,
            'api_key_required'   => (bool)($firewall['_auth']['confirmed'] ?? false),
            'signature_required' => $mode === 'require_signed'
                || ($mode === 'prefer_signed' && (int)($firewall['agent_signing_supported'] ?? 0) === 1),
            'legacy_exempt'      => (bool)($firewall['_auth']['legacy_exempt'] ?? false),
        ];
    }
}

if (!function_exists('agent_request_input')) {
    /**
     * Normalised request body for agent endpoints.
     *
     * Accepts JSON (the agent's normal encoding) and falls back to form fields,
     * so endpoints do not each re-implement the same branch.
     */
    function agent_request_input(): array {
        $body = agent_raw_body();
        if ($body !== '') {
            $decoded = json_decode($body, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
        if (!empty($_POST)) {
            return $_POST;
        }
        if (!empty($_GET)) {
            return $_GET;
        }
        return [];
    }
}

if (!defined('AGENT_EMPTY_BODY_SHA256')) {
    define('AGENT_EMPTY_BODY_SHA256', hash('sha256', ''));
}

if (!function_exists('agent_shell_header_function')) {
    /**
     * One-line POSIX sh function, for commands queued to a firewall, that
     * prints the agent's request headers - api_key and, when the firewall
     * holds a signing secret, the HMAC signature - one per line for
     * `curl -H @-`.
     *
     *   opnmgr_hdrs METHOD PATH BODY_SHA256_HEX
     *
     * Expects $KEY to hold the api_key. Signs exactly as the agent's
     * signing_headers() does and inc/agent_auth.php verifies:
     *   METHOD \n PATH \n TIMESTAMP \n NONCE \n SHA256HEX(BODY)
     * Without a secret (an agent that has not adopted one) it prints only the
     * key, which is what such an agent sent before 3.85.0.
     *
     * @since 3.85.0
     */
    function agent_shell_header_function(): string {
        return 'opnmgr_hdrs() { '
            . '[ -n "$KEY" ] && printf \'X-OPNMGR-API-Key: %s\\n\' "$KEY"; '
            . 'SEC=$(cat /usr/local/etc/opnmanager_api_secret 2>/dev/null); '
            . '[ -n "$SEC" ] && command -v openssl >/dev/null 2>&1 || return 0; '
            . 'TS=$(date +%s); '
            . 'N=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d \' \\n\'); '
            . 'SIG=$(printf \'%s\\n%s\\n%s\\n%s\\n%s\' "$1" "$2" "$TS" "$N" "$3" | openssl dgst -sha256 -hmac "$SEC" -r | cut -d\' \' -f1); '
            . '[ -n "$SIG" ] && printf \'X-OPNMGR-Timestamp: %s\\nX-OPNMGR-Nonce: %s\\nX-OPNMGR-Signature: %s\\n\' "$TS" "$N" "$SIG"; '
            . 'return 0; };';
    }
}

if (!function_exists('agent_shell_signed_form_post')) {
    /**
     * Shell lines for a firewall-side, signed application/x-www-form-urlencoded
     * POST to this manager, ending in the curl call (append `|| { ... }`).
     *
     * curl --data-urlencode builds the body itself, so the script could not
     * know the bytes to sign; this builds the body explicitly instead and
     * signs exactly that. The api_key travels in the header via stdin rather
     * than in the body (and argv). Expects $KEY and $HW to be set; $HW is
     * checked to be URL-safe. Static field values are URL-encoded here.
     *
     * @param string $url        Absolute manager URL
     * @param array  $static     name => server-side value (encoded here)
     * @param string $curlExtra  extra curl options, e.g. '-o "$TMP"'
     * @since 3.85.0
     */
    function agent_shell_signed_form_post(string $url, array $static, string $curlExtra): string {
        $path = parse_url($url, PHP_URL_PATH) ?: '/';
        $pairs = [];
        foreach ($static as $k => $v) {
            if ($k === 'hardware_id') {
                continue;
            }
            $pairs[] = rawurlencode((string)$k) . '=' . rawurlencode((string)$v);
        }
        $first = array_shift($pairs);
        $body = $first . '&hardware_id=$HW' . ($pairs ? '&' . implode('&', $pairs) : '');
        return implode("\n", [
            'case "$HW" in *[!A-Za-z0-9_.-]*|"") echo "ERROR: unexpected hardware id"; exit 1 ;; esac',
            agent_shell_header_function(),
            'OPNMGR_BODY="' . $body . '"',
            'OPNMGR_BSHA=$(printf \'%s\' "$OPNMGR_BODY" | openssl dgst -sha256 -r 2>/dev/null | cut -d\' \' -f1)',
            'opnmgr_hdrs POST ' . $path . ' "$OPNMGR_BSHA" | curl -sS -f ' . $curlExtra
                . ' -H @- -H "Content-Type: application/x-www-form-urlencoded" --data-binary "$OPNMGR_BODY" ' . $url,
        ]);
    }
}

if (!function_exists('buildAgentReinstallCommand')) {
    /**
     * Shell command that makes a firewall re-fetch and reinstall its agent.
     *
     * reinstall_agent.php and uninstall_agent.php serve scripts that the
     * firewall pipes into sh as root, so they are authenticated like any other
     * agent request. The credentials are read on the firewall from the agent's
     * own files rather than being interpolated into the command, so the command
     * text - which is stored in firewall_commands and shown in the UI - never
     * contains a secret.
     *
     * @param string $serverHost Hostname the agent should call back to
     * @param int    $firewallId
     * @param string $action     'reinstall' or 'uninstall'
     */
    function buildAgentReinstallCommand(string $serverHost, int $firewallId, string $action = 'reinstall'): string {
        $endpoint = $action === 'uninstall' ? 'uninstall_agent.php' : 'reinstall_agent.php';
        $script   = $action === 'uninstall' ? '/tmp/uninstall_agent.sh' : '/tmp/reinstall_agent.sh';

        // Host comes from SERVER_NAME or configuration, never from a request
        // header, but strip anything that is not host-safe as a belt-and-braces
        // guard against it ever being used to inject shell metacharacters.
        $host = preg_replace('/[^A-Za-z0-9.\-:]/', '', $serverHost);
        if ($host === '') {
            $host = opnmgr_server_host();
        }
        if ($host === '') {
            throw new RuntimeException(
                "This manager's URL is not configured, so an agent reinstall command "
                . 'cannot be built. Set the server_url setting or APP_URL in .env.'
            );
        }

        // The key travels in a header (authenticateAgentRequest() accepts
        // X-OPNMGR-API-Key), not the query string, where it was written to the
        // manager's access log on every use. Headers are fed to curl on stdin
        // by the printf builtin, so the key is not in any process's argv.
        // Since 3.85.0 the request is also HMAC-signed with the agent's
        // api_secret (when the firewall holds one), so it works under
        // require_signed; the query string is not covered by the signature,
        // but firewall_id selects the secret, so it cannot be swapped. TLS is
        // verified. -f stops an error page being saved and run as sh. One
        // subshell, so callers can redirect or background the whole thing.
        $path = '/' . $endpoint;
        return sprintf(
            '(HW=$(cat /usr/local/etc/opnmanager_hardware_id 2>/dev/null); '
            . 'KEY=$(cat /usr/local/etc/opnmanager_api_key 2>/dev/null); '
            . str_replace('%', '%%', agent_shell_header_function()) . ' '
            . 'S=$(mktemp -t %s) && '
            . 'opnmgr_hdrs GET %s %s | curl -fsS --max-time 30 -H @- -o "$S" "https://%s%s?firewall_id=%d&hardware_id=$HW" '
            . '&& sh "$S"; rc=$?; rm -f "$S"; exit $rc)',
            basename($script, '.sh'), $path, AGENT_EMPTY_BODY_SHA256, $host, $path, $firewallId
        );
    }
}

if (!function_exists('agent_reset_request_authorized')) {
    /**
     * Authorization for an operator-initiated agent reset.
     *
     * One policy for every way of asking: the supported API
     * (api/reset_agent.php) and the legacy page (admin/reset_agent.php), which
     * used to require only a login and no CSRF token before running the reset
     * CLI. An administrator holding agent.restart, with a valid CSRF token.
     * Checked before any command is queued or subprocess started.
     *
     * @return array{ok:bool, status:int, error:string}
     * @since 3.79.0
     */
    function agent_reset_request_authorized(?string $csrfToken): array {
        if (!function_exists('isLoggedIn') || !isLoggedIn()) {
            return ['ok' => false, 'status' => 401, 'error' => 'Authentication required'];
        }
        if (!isAdmin() || !function_exists('can') || !can('agent.restart')) {
            return ['ok' => false, 'status' => 403, 'error' => 'Administrator access required to reset an agent'];
        }
        if (!function_exists('csrf_verify') || !csrf_verify((string)$csrfToken)) {
            return ['ok' => false, 'status' => 403, 'error' => 'Invalid CSRF token'];
        }
        return ['ok' => true, 'status' => 200, 'error' => ''];
    }
}
