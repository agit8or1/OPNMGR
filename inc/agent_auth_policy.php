<?php
/**
 * Agent authentication policy: which mode is in force, who chose it, and the
 * fleet's readiness for it.
 *
 * Until 3.85.0 a missing, empty, misspelt or unreadable agent_auth_mode
 * resolved to `compatibility`, the weakest mode, and nothing said so. Now:
 *
 *   - require_signed is the default and the fallback. A missing row, an empty
 *     value, an unknown value or a failed read all enforce require_signed.
 *   - A weaker mode (prefer_signed, compatibility) takes effect only with an
 *     acknowledgement row (agent_auth_mode_ack) naming that same mode, written
 *     by agent_auth_set_mode() - i.e. by an administrator on
 *     agent_authentication.php or the CLI - or by migration 0037 for a mode an
 *     installation stored before 3.85.0. A weaker mode without one (a typo, a
 *     hand edit, a partial import) is ignored and reported.
 *   - The generic save_setting() refuses both rows, so no settings form can
 *     change the mode by accident.
 *   - A database restore that would leave a weaker mode in force is reverted
 *     to the pre-restore mode (agent_auth_guard_after_restore()).
 *
 * Moving an existing fleet to require_signed without an outage:
 *   - agent_auth_inventory() lists which firewalls sign and which rely on
 *     legacy authentication.
 *   - A per-firewall exemption (agent_auth_legacy_until, at most 30 days)
 *     keeps a named laggard checking in unsigned under require_signed.
 *   - A new agent's first check-in may be unsigned under require_signed only
 *     while its enrolment window is open, and that response carries nothing
 *     but its credentials (see authenticateAgentRequest()).
 *
 * @since 3.85.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/crypto.php';

if (!defined('AGENT_AUTH_DEFAULT_MODE')) {
    define('AGENT_AUTH_DEFAULT_MODE', 'require_signed');
    /** Strongest first. */
    define('AGENT_AUTH_MODES', ['require_signed' => 3, 'prefer_signed' => 2, 'compatibility' => 1]);
    define('AGENT_AUTH_PROTECTED_SETTINGS', ['agent_auth_mode', 'agent_auth_mode_ack']);
    define('AGENT_AUTH_MAX_EXEMPTION_DAYS', 30);
}

if (!function_exists('agent_auth_mode_rank')) {
    /** 3 strongest .. 1 weakest; 0 for anything that is not a mode. */
    function agent_auth_mode_rank(?string $mode): int {
        return AGENT_AUTH_MODES[(string)$mode] ?? 0;
    }

    /**
     * Decode an acknowledgement row. Null unless it is well-formed and names a
     * known mode.
     */
    function agent_auth_parse_ack(?string $raw): ?array {
        if ($raw === null || trim($raw) === '') {
            return null;
        }
        $ack = json_decode($raw, true);
        if (!is_array($ack) || agent_auth_mode_rank($ack['mode'] ?? null) === 0
            || !is_string($ack['by'] ?? null) || $ack['by'] === ''
            || !is_string($ack['at'] ?? null) || $ack['at'] === '') {
            return null;
        }
        $ack['source'] = in_array($ack['source'] ?? '', ['admin', 'upgrade', 'cli', 'restore'], true)
            ? $ack['source'] : 'admin';
        $ack['reason'] = (string)($ack['reason'] ?? '');
        return $ack;
    }

    /**
     * Decide the effective mode from the two stored rows. Pure: no I/O.
     *
     * @param string|null|false $stored  agent_auth_mode (null/false: no row)
     * @param string|null|false $ackRaw  agent_auth_mode_ack
     * @param bool              $readOk  false when the settings read failed
     * @return array{mode:string, stored:?string, status:string, ack:?array, message:string, secure:bool}
     */
    function agent_auth_policy_evaluate($stored, $ackRaw, bool $readOk = true): array {
        $out = ['mode' => AGENT_AUTH_DEFAULT_MODE, 'stored' => null, 'status' => 'ok', 'ack' => null, 'message' => '', 'secure' => true];

        if (!$readOk) {
            $out['status']  = 'error';
            $out['message'] = 'The settings table could not be read; require_signed is enforced until it can be.';
            return $out;
        }
        if ($stored === null || $stored === false || trim((string)$stored) === '') {
            $out['status']  = 'missing';
            $out['message'] = 'agent_auth_mode is not configured; the secure default require_signed is enforced. '
                            . 'Save a mode on Agent authentication (or run scripts/agent_auth_status.php --set-mode require_signed) to record it.';
            return $out;
        }

        $stored = (string)$stored;
        $out['stored'] = $stored;
        $normalised = strtolower(trim($stored));

        if (agent_auth_mode_rank($normalised) === 0 || $normalised !== $stored) {
            $out['status']  = 'invalid';
            $out['message'] = sprintf(
                'agent_auth_mode holds an unrecognised value (%s); require_signed is enforced. Valid values: %s.',
                substr(preg_replace('/[^A-Za-z0-9_\-]/', '?', $stored), 0, 40),
                implode(', ', array_keys(AGENT_AUTH_MODES))
            );
            return $out;
        }

        if ($stored === AGENT_AUTH_DEFAULT_MODE) {
            $out['ack'] = agent_auth_parse_ack($ackRaw === false ? null : $ackRaw);
            return $out;
        }

        $ack = agent_auth_parse_ack($ackRaw === false ? null : $ackRaw);
        if ($ack === null || $ack['mode'] !== $stored) {
            $out['status']  = 'unacknowledged';
            $out['message'] = sprintf(
                'agent_auth_mode is set to %s without an administrator acknowledgement, so require_signed is enforced. '
                . 'Enable %s on Agent authentication if it is really wanted.',
                $stored, $stored
            );
            return $out;
        }

        $out['mode']   = $stored;
        $out['ack']    = $ack;
        $out['secure'] = false;
        $out['message'] = $stored === 'compatibility'
            ? 'Legacy compatibility authentication is enabled: agents that do not sign their requests are accepted.'
            : 'prefer_signed is enabled: agents that have never signed are accepted unsigned.';
        return $out;
    }

    /**
     * The policy in force for this request. Cached per process; pass
     * $refresh after changing it.
     */
    function agent_auth_policy(bool $refresh = false): array {
        static $cache = null;
        if ($cache !== null && !$refresh) {
            return $cache;
        }
        $stored = null;
        $ack = null;
        $ok = true;
        try {
            $stmt = db()->prepare("SELECT `name`, `value` FROM settings WHERE `name` IN ('agent_auth_mode', 'agent_auth_mode_ack')");
            $stmt->execute();
            $rows = $stmt->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
            $stored = array_key_exists('agent_auth_mode', $rows) ? (string)$rows['agent_auth_mode'] : null;
            $ack    = array_key_exists('agent_auth_mode_ack', $rows) ? (string)$rows['agent_auth_mode_ack'] : null;
        } catch (Throwable $e) {
            error_log('OPNMGR: could not read agent authentication policy: ' . $e->getMessage());
            $ok = false;
        }
        $cache = agent_auth_policy_evaluate($stored, $ack, $ok);

        if ($cache['status'] === 'invalid' || $cache['status'] === 'unacknowledged') {
            // Once per process: loud in the log, never a downgrade.
            static $logged = false;
            if (!$logged) {
                $logged = true;
                error_log('OPNMGR agent auth policy: ' . $cache['message']);
            }
        }
        return $cache;
    }
}

if (!function_exists('agent_auth_set_mode')) {
    /**
     * The one supported way to change the fleet mode.
     *
     * A weaker mode needs a reason (it is recorded with the actor in the
     * acknowledgement and the audit log). require_signed clears the
     * acknowledgement.
     *
     * @param string $source 'admin' (web), 'cli', 'restore'
     * @return array{ok:bool, error:string, previous:string, mode:string}
     */
    function agent_auth_set_mode(string $mode, string $actor, string $reason = '', string $source = 'admin'): array {
        $mode = trim($mode);
        $previous = agent_auth_policy(true)['mode'];
        if (agent_auth_mode_rank($mode) === 0) {
            return ['ok' => false, 'error' => 'Unknown mode. Valid: ' . implode(', ', array_keys(AGENT_AUTH_MODES)), 'previous' => $previous, 'mode' => $previous];
        }
        $reason = trim(preg_replace('/\s+/', ' ', $reason));
        if ($mode !== AGENT_AUTH_DEFAULT_MODE && mb_strlen($reason) < 10) {
            return ['ok' => false, 'error' => 'Give a reason of at least ten characters for weakening agent authentication.', 'previous' => $previous, 'mode' => $previous];
        }
        $actor = substr(trim($actor) !== '' ? trim($actor) : 'unknown', 0, 100);

        $pdo = db();
        $pdo->beginTransaction();
        try {
            $pdo->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')
                ->execute(['agent_auth_mode', $mode]);
            if ($mode === AGENT_AUTH_DEFAULT_MODE) {
                $pdo->prepare("DELETE FROM settings WHERE `name` = 'agent_auth_mode_ack'")->execute();
            } else {
                $ack = json_encode([
                    'mode'   => $mode,
                    'source' => in_array($source, ['admin', 'cli', 'restore'], true) ? $source : 'admin',
                    'by'     => $actor,
                    'at'     => date('Y-m-d H:i:s'),
                    'reason' => mb_substr($reason, 0, 255),
                ], JSON_UNESCAPED_SLASHES);
                $pdo->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')
                    ->execute(['agent_auth_mode_ack', $ack]);
            }
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            error_log('OPNMGR: could not change agent_auth_mode: ' . $e->getMessage());
            return ['ok' => false, 'error' => 'The mode could not be saved.', 'previous' => $previous, 'mode' => $previous];
        }

        agent_auth_policy(true);
        if (function_exists('audit_log')) {
            try {
                audit_log('agent.auth.mode_changed', [
                    'success'     => true,
                    'object_type' => 'setting',
                    'object_id'   => 'agent_auth_mode',
                    'message'     => "Agent authentication mode changed from {$previous} to {$mode} by {$actor} ({$source})",
                    'metadata'    => ['from' => $previous, 'to' => $mode, 'source' => $source, 'reason' => mb_substr($reason, 0, 255)],
                ]);
            } catch (Throwable $e) {
                error_log('OPNMGR: could not audit agent_auth_mode change: ' . $e->getMessage());
            }
        }
        return ['ok' => true, 'error' => '', 'previous' => $previous, 'mode' => $mode];
    }
}

if (!function_exists('agent_auth_legacy_exempt')) {
    /** Is this firewall inside an unexpired legacy exemption? */
    function agent_auth_legacy_exempt(array $firewall): bool {
        $until = (string)($firewall['agent_auth_legacy_until'] ?? '');
        if ($until === '') {
            return false;
        }
        $ts = strtotime($until);
        return $ts !== false && $ts > time();
    }

    /**
     * Allow one firewall's agent to authenticate without signing, for at most
     * AGENT_AUTH_MAX_EXEMPTION_DAYS, whatever the fleet mode.
     */
    function agent_auth_set_exemption(int $firewallId, int $days, string $reason, string $actor): array {
        $reason = trim(preg_replace('/\s+/', ' ', $reason));
        if ($days < 1 || $days > AGENT_AUTH_MAX_EXEMPTION_DAYS) {
            return ['ok' => false, 'error' => 'An exemption lasts 1 to ' . AGENT_AUTH_MAX_EXEMPTION_DAYS . ' days.'];
        }
        if (mb_strlen($reason) < 10) {
            return ['ok' => false, 'error' => 'Give a reason of at least ten characters.'];
        }
        $stmt = db()->prepare(
            'UPDATE firewalls
                SET agent_auth_legacy_until = DATE_ADD(NOW(), INTERVAL ? DAY),
                    agent_auth_legacy_reason = ?, agent_auth_legacy_set_by = ?
              WHERE id = ?'
        );
        $stmt->execute([$days, mb_substr($reason, 0, 255), substr($actor, 0, 100), $firewallId]);
        if ($stmt->rowCount() !== 1) {
            return ['ok' => false, 'error' => 'No such firewall.'];
        }
        audit_log_agent('agent.auth.exemption_set', $firewallId, [
            'message'  => "Legacy (unsigned) agent authentication allowed for {$days} day(s) by {$actor}",
            'metadata' => ['days' => $days, 'reason' => mb_substr($reason, 0, 255), 'by' => $actor],
        ]);
        return ['ok' => true, 'error' => ''];
    }

    function agent_auth_clear_exemption(int $firewallId, string $actor): array {
        db()->prepare(
            'UPDATE firewalls SET agent_auth_legacy_until = NULL, agent_auth_legacy_reason = NULL, agent_auth_legacy_set_by = NULL WHERE id = ?'
        )->execute([$firewallId]);
        audit_log_agent('agent.auth.exemption_cleared', $firewallId, [
            'message' => "Legacy agent authentication exemption removed by {$actor}",
        ]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('agent_auth_request_rotation')) {
    /**
     * Generate a new api_key/api_secret pair for a firewall.
     *
     * The pair is handed to the agent on its next authenticated check-in.
     * Until the agent uses it, the old pair keeps working; the first request
     * authenticated with the new pair retires the old one.
     */
    function agent_auth_request_rotation(int $firewallId, string $actor): array {
        $stmt = db()->prepare('SELECT agent_api_key FROM firewalls WHERE id = ?');
        $stmt->execute([$firewallId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            return ['ok' => false, 'error' => 'No such firewall.'];
        }
        if ((opnmgr_decrypt($row['agent_api_key'] ?? null) ?? '') === '') {
            return ['ok' => false, 'error' => 'This firewall has no credentials yet; they are issued on its first check-in.'];
        }
        $key = opnmgr_encrypt(opnmgr_random_secret(32));
        $sec = opnmgr_encrypt(opnmgr_random_secret(32));
        db()->prepare(
            'UPDATE firewalls
                SET agent_api_key_pending = ?, agent_api_secret_pending = ?,
                    agent_credentials_rotation_requested_at = NOW()
              WHERE id = ?'
        )->execute([$key, $sec, $firewallId]);
        audit_log_agent('agent.credentials.rotation_requested', $firewallId, [
            'message' => "Agent credential rotation requested by {$actor}; the old pair stays valid until the agent adopts the new one",
        ]);
        return ['ok' => true, 'error' => ''];
    }

    function agent_auth_cancel_rotation(int $firewallId, string $actor): array {
        db()->prepare(
            'UPDATE firewalls SET agent_api_key_pending = NULL, agent_api_secret_pending = NULL,
                    agent_credentials_rotation_requested_at = NULL WHERE id = ?'
        )->execute([$firewallId]);
        audit_log_agent('agent.credentials.rotation_cancelled', $firewallId, [
            'message' => "Agent credential rotation cancelled by {$actor}",
        ]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('agent_auth_inventory')) {
    /**
     * Every firewall with how its agent authenticates.
     *
     * method:
     *   signed            - has sent a valid HMAC signature
     *   api_key_only      - presents its api_key but has never signed
     *   hardware_id_only  - authenticates on hardware_id alone (legacy)
     *   not_enrolled      - no agent has claimed it yet
     *
     * legacy = api_key_only or hardware_id_only. refused_under_require_signed
     * = would be refused if require_signed were enforced now (legacy and not
     * exempt).
     */
    function agent_auth_inventory(): array {
        $rows = db()->query(
            "SELECT id, hostname, agent_version, last_checkin, hardware_id,
                    api_key_confirmed, agent_signing_supported, agent_last_signed_at,
                    agent_auth_failures, agent_last_auth_failure_at, agent_clock_skew_seconds,
                    agent_auth_legacy_until, agent_auth_legacy_reason, agent_auth_legacy_set_by,
                    agent_credentials_rotation_requested_at, agent_credentials_rotated_at,
                    (agent_api_key IS NOT NULL AND agent_api_key <> '') AS has_credentials,
                    (agent_api_key_pending IS NOT NULL AND agent_api_key_pending <> '') AS rotation_pending
               FROM firewalls ORDER BY hostname"
        )->fetchAll(PDO::FETCH_ASSOC);

        foreach ($rows as &$r) {
            if ((string)($r['hardware_id'] ?? '') === '') {
                $method = 'not_enrolled';
            } elseif ((int)$r['agent_signing_supported'] === 1) {
                $method = 'signed';
            } elseif ((int)$r['api_key_confirmed'] === 1) {
                $method = 'api_key_only';
            } else {
                $method = 'hardware_id_only';
            }
            $r['method']  = $method;
            $r['legacy']  = in_array($method, ['api_key_only', 'hardware_id_only'], true);
            $r['exempt']  = agent_auth_legacy_exempt($r);
            $r['refused_under_require_signed'] = $r['legacy'] && !$r['exempt'];
            $r['rotation_pending'] = (bool)$r['rotation_pending'];
            $r['has_credentials']  = (bool)$r['has_credentials'];
            unset($r['hardware_id']); // an identifier, but no need to display it
        }
        unset($r);
        return $rows;
    }

    /** Counts per method plus the readiness figure the UI and CLI show. */
    function agent_auth_inventory_summary(array $inventory): array {
        $s = ['total' => count($inventory), 'signed' => 0, 'api_key_only' => 0, 'hardware_id_only' => 0,
              'not_enrolled' => 0, 'legacy' => 0, 'exempt' => 0, 'refused_under_require_signed' => 0, 'rotation_pending' => 0];
        foreach ($inventory as $r) {
            $s[$r['method']]++;
            $s['legacy']   += $r['legacy'] ? 1 : 0;
            $s['exempt']   += $r['exempt'] ? 1 : 0;
            $s['refused_under_require_signed'] += $r['refused_under_require_signed'] ? 1 : 0;
            $s['rotation_pending'] += $r['rotation_pending'] ? 1 : 0;
        }
        return $s;
    }
}

if (!function_exists('agent_auth_validate_config')) {
    /**
     * Configuration check for the UI and `scripts/agent_auth_status.php --check`.
     *
     * errors: the stored configuration is not what is enforced, or enforcing
     * it refuses firewalls. warnings: legacy authentication is in use, or a
     * related setting is out of range.
     *
     * @return array{ok:bool, errors:string[], warnings:string[], policy:array, summary:array}
     */
    function agent_auth_validate_config(): array {
        $policy = agent_auth_policy(true);
        $errors = [];
        $warnings = [];

        if (in_array($policy['status'], ['invalid', 'unacknowledged', 'error'], true)) {
            $errors[] = $policy['message'];
        } elseif ($policy['status'] === 'missing') {
            $warnings[] = $policy['message'];
        }
        if (!$policy['secure']) {
            $warnings[] = $policy['message'] . sprintf(
                ' Acknowledged by %s on %s (%s).',
                $policy['ack']['by'] ?? '?', $policy['ack']['at'] ?? '?', $policy['ack']['source'] ?? '?'
            );
        }

        $raw = [];
        try {
            $raw = db()->query("SELECT `name`, `value` FROM settings WHERE `name` IN ('agent_signature_window', 'agent_claim_window_hours')")
                       ->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
        } catch (Throwable $e) {
            $errors[] = 'Settings could not be read.';
        }
        if (isset($raw['agent_signature_window'])) {
            $w = $raw['agent_signature_window'];
            if (!ctype_digit((string)$w) || (int)$w < 30 || (int)$w > 3600) {
                $warnings[] = 'agent_signature_window must be 30-3600 seconds; 300 is being used.';
            }
        }
        if (isset($raw['agent_claim_window_hours']) && (string)$raw['agent_claim_window_hours'] === '0') {
            $warnings[] = 'agent_claim_window_hours is 0: any agent that knows an unclaimed firewall id can claim it and receive credentials.';
        }

        $summary = [];
        try {
            $summary = agent_auth_inventory_summary(agent_auth_inventory());
            if ($policy['mode'] === 'require_signed' && $summary['refused_under_require_signed'] > 0) {
                $errors[] = sprintf(
                    '%d enrolled firewall(s) do not sign and have no exemption; require_signed is refusing them. '
                    . 'Upgrade their agents (1.6.4+ signs) or grant a time-limited exemption on Agent authentication.',
                    $summary['refused_under_require_signed']
                );
            }
            if ($summary['exempt'] > 0) {
                $warnings[] = sprintf('%d firewall(s) hold a legacy exemption and may authenticate unsigned until it expires.', $summary['exempt']);
            }
        } catch (Throwable $e) {
            $errors[] = 'The firewall inventory could not be read (has migration 0037 run?).';
        }

        return ['ok' => $errors === [], 'errors' => $errors, 'warnings' => $warnings, 'policy' => $policy, 'summary' => $summary];
    }
}

if (!function_exists('agent_auth_snapshot')) {
    /** State to compare against after a database restore. */
    function agent_auth_snapshot(): array {
        $p = agent_auth_policy(true);
        $ackRaw = null;
        try {
            $s = db()->prepare("SELECT `value` FROM settings WHERE `name` = 'agent_auth_mode_ack'");
            $s->execute();
            $v = $s->fetchColumn();
            $ackRaw = $v === false ? null : (string)$v;
        } catch (Throwable $e) {
        }
        $exempt = [];
        try {
            $exempt = db()->query('SELECT id, agent_auth_legacy_until FROM firewalls WHERE agent_auth_legacy_until > NOW()')
                          ->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
        } catch (Throwable $e) {
        }
        return ['mode' => $p['mode'], 'ack_raw' => $ackRaw, 'exempt' => $exempt];
    }

    /**
     * After a database restore (or any bulk import of settings/firewalls),
     * make sure it did not weaken agent authentication behind the operator's
     * back:
     *   - a weaker effective mode is put back to the pre-restore mode;
     *   - legacy exemptions the restored data carries that were not active
     *     before are removed.
     *
     * @return string[] What was changed, for the operator. Empty: nothing.
     */
    function agent_auth_guard_after_restore(array $before, string $actor): array {
        $notes = [];
        $after = agent_auth_policy(true);

        // Judge the stored value as well as the effective one: a pre-3.85.0
        // backup holding `compatibility` with no acknowledgement enforces
        // require_signed now, but migration 0037 would acknowledge it as an
        // upgrade the next time migrate.php runs.
        $restoredRank = agent_auth_mode_rank($after['mode']);
        $storedRank = agent_auth_mode_rank($after['stored']);
        if ($storedRank > 0) {
            $restoredRank = min($restoredRank, $storedRank);
        }
        $restoredLabel = $storedRank > 0 && $storedRank < agent_auth_mode_rank($after['mode']) ? (string)$after['stored'] : $after['mode'];

        if ($restoredRank < agent_auth_mode_rank($before['mode'])) {
            $pdo = db();
            $pdo->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')
                ->execute(['agent_auth_mode', $before['mode']]);
            if ($before['mode'] === AGENT_AUTH_DEFAULT_MODE || $before['ack_raw'] === null) {
                $pdo->prepare("DELETE FROM settings WHERE `name` = 'agent_auth_mode_ack'")->execute();
            } else {
                $pdo->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')
                    ->execute(['agent_auth_mode_ack', $before['ack_raw']]);
            }
            agent_auth_policy(true);
            $notes[] = sprintf(
                'The restored data set agent authentication to %s; it was kept at %s. Change it on Agent authentication if the weaker mode is intended.',
                $restoredLabel, $before['mode']
            );
            audit_log('agent.auth.restore_guard', [
                'success' => true, 'object_type' => 'setting', 'object_id' => 'agent_auth_mode',
                'message' => "Restore would have lowered agent_auth_mode from {$before['mode']} to {$restoredLabel}; kept {$before['mode']} ({$actor})",
            ]);
        }

        try {
            $restoredExempt = db()->query('SELECT id FROM firewalls WHERE agent_auth_legacy_until > NOW()')->fetchAll(PDO::FETCH_COLUMN) ?: [];
            $clear = array_values(array_diff(array_map('intval', $restoredExempt), array_map('intval', array_keys($before['exempt']))));
            foreach ($clear as $id) {
                db()->prepare('UPDATE firewalls SET agent_auth_legacy_until = NULL, agent_auth_legacy_reason = NULL, agent_auth_legacy_set_by = NULL WHERE id = ?')
                    ->execute([$id]);
                audit_log_agent('agent.auth.restore_guard', $id, ['message' => 'Legacy exemption from restored data removed']);
            }
            if ($clear) {
                $notes[] = sprintf('%d legacy exemption(s) carried by the restored data were removed.', count($clear));
            }
        } catch (Throwable $e) {
            // Pre-0037 backup: the columns may not exist until migrate.php runs.
        }
        return $notes;
    }
}

if (!function_exists('agent_auth_remediation')) {
    /**
     * Can the configuration be fixed with one click, and what would it do?
     *
     * The fix is always the same: store require_signed (clearing any
     * acknowledgement). It is offered only when that cannot cut off an
     * enrolled firewall, i.e. none would be refused (never signed and not
     * exempt). Otherwise the operator is pointed at the inventory.
     *
     * @return array{needed:bool, possible:bool, refused:int, reason:string}
     * @since 3.85.1
     */
    function agent_auth_remediation(): array {
        $p = agent_auth_policy();
        $needed = !($p['status'] === 'ok' && $p['secure']);
        $refused = 0;
        try {
            $refused = agent_auth_inventory_summary(agent_auth_inventory())['refused_under_require_signed'];
        } catch (Throwable $e) {
            return ['needed' => $needed, 'possible' => false, 'refused' => 0,
                    'reason' => 'The firewall inventory could not be read, so the effect of require_signed cannot be checked.'];
        }
        if ($refused > 0) {
            return ['needed' => $needed, 'possible' => false, 'refused' => $refused,
                    'reason' => sprintf('%d enrolled firewall(s) have never signed and hold no exemption; require_signed would refuse them. Upgrade or exempt them first.', $refused)];
        }
        return ['needed' => $needed, 'possible' => $needed, 'refused' => 0, 'reason' => ''];
    }

    /**
     * Apply the one-click fix: store require_signed. Re-checks on the server
     * that no enrolled firewall would be refused at the moment of the change.
     */
    function agent_auth_remediate(string $actor): array {
        $r = agent_auth_remediation();
        if (!$r['needed']) {
            return ['ok' => true, 'error' => '', 'changed' => false];
        }
        if (!$r['possible']) {
            return ['ok' => false, 'error' => $r['reason'], 'changed' => false];
        }
        $set = agent_auth_set_mode(AGENT_AUTH_DEFAULT_MODE, $actor, 'one-click remediation', 'admin');
        return ['ok' => $set['ok'], 'error' => $set['error'], 'changed' => $set['ok']];
    }
}

if (!function_exists('agent_auth_status_banner')) {
    /**
     * Interface warning for a weaker mode in force, or a stored configuration
     * that is being overridden. '' when require_signed is configured cleanly.
     *
     * Since 3.85.1 it carries a one-click "Switch to require_signed" button
     * for users holding security.manage, when switching cannot refuse an
     * enrolled firewall; otherwise it says which firewalls block it.
     */
    function agent_auth_status_banner(): string {
        $p = agent_auth_policy();
        if ($p['status'] === 'ok' && $p['secure']) {
            return '';
        }
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $fix = agent_auth_remediation();
        $canFix = function_exists('can') && can('security.manage') && function_exists('csrf_token');
        $action = '';
        if ($canFix && $fix['possible']) {
            $action = '<form method="post" action="/agent_authentication.php" class="d-inline-block mt-2 me-2">'
                    . '<input type="hidden" name="csrf" value="' . $h(csrf_token()) . '">'
                    . '<input type="hidden" name="action" value="remediate">'
                    . '<button type="submit" class="btn btn-sm btn-light">'
                    . '<i class="fas fa-shield-halved me-1"></i>Switch to require_signed</button>'
                    . '</form><span class="small">Every enrolled firewall already signs; none will be cut off.</span>';
        } elseif ($fix['refused'] > 0) {
            $action = '<div class="small mt-2">One-click fix unavailable: ' . $h($fix['reason'])
                    . ' <a class="alert-link" href="/agent_authentication.php">Open the inventory</a>.</div>';
        }

        if (!$p['secure']) {
            $ack = $p['ack'] ?? [];
            return '<div class="alert alert-danger mb-3" role="alert">'
                 . '<i class="fas fa-triangle-exclamation me-2"></i>'
                 . '<strong>Security warning: legacy agent authentication is enabled ('
                 . $h($p['mode']) . ').</strong> ' . $h($p['message'])
                 . ' Anyone who learns a firewall\'s hardware ID or API key can impersonate its agent.'
                 . '<div class="small mt-2">Acknowledged by ' . $h($ack['by'] ?? '?') . ' on ' . $h($ack['at'] ?? '?')
                 . ' (' . $h($ack['source'] ?? '?') . '). '
                 . '<a class="alert-link" href="/agent_authentication.php">Review the inventory</a>.</div>'
                 . $action
                 . '</div>';
        }
        return '<div class="alert alert-warning mb-3" role="alert">'
             . '<i class="fas fa-key me-2"></i><strong>Agent authentication configuration needs attention.</strong> '
             . $h($p['message'])
             . ' <a class="alert-link" href="/agent_authentication.php">Agent authentication</a>'
             . $action . '</div>';
    }
}
