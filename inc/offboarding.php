<?php
/**
 * Customer handover and offboarding: a customer leaving the MSP (docs/ONBOARDING.md, "Offboarding").
 *
 * Steps, each recorded with its result on a receipt (offboarding_runs + an audit_log entry):
 *   - dependency preview: firewalls, sites, reports, schedules, share links, integration destinations, Connect
 *     mappings, probes, API tokens of staff limited to this customer, queued commands and update jobs;
 *   - consented export: a JSON file of the customer's inventory and report metadata, never secrets, only with an
 *     explicit consent checkbox and a reason, and audited;
 *   - legal hold / retention: a hold blocks deleting the customer, its firewalls and their backups (customers.php,
 *     api/delete_firewall.php, api/delete_backup.php, onboarding rollback). Offboarding itself never deletes: the
 *     default retention keeps all history. There is no bulk purge;
 *   - job drain: pending and sent commands and pending window-update jobs for its firewalls are cancelled with the
 *     reason;
 *   - revocation: API tokens of staff whose customer scope is exactly this customer are revoked; integration
 *     destinations and probes bound to it are disabled; report share links are revoked; Connect tenant grants
 *     (the mapping to the peer) are deactivated, not deleted;
 *   - agent access: every firewall of the customer gets agent_disabled_at. inc/agent_auth.php then refuses every
 *     agent request (403 agent_disabled) before anything is bound, issued or read, and queue_firewall_command() refuses
 *     new work, so a disconnected agent can neither fetch nor replay jobs. Pending credential rotations are dropped.
 *     The stored credentials are kept (encrypted) on purpose: clearing them would let an unconfirmed agent be issued
 *     new ones under a non-mandatory signing mode;
 *   - the customer is marked inactive and offboarded.
 *
 * Nothing is ever reassigned to another customer: no statement here changes a customer_id. Staff accounts limited to
 * this customer are listed on the receipt but not changed - removing their last scope row would make them
 * unrestricted. Administrators only (customer.offboard).
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/customers.php';

if (!function_exists('offb_customer')) {
    /** The customer, or null when missing or outside the user's scope. */
    function offb_customer(int $id): ?array {
        if ($id <= 0 || !scope_can_customer($id)) {
            return null;
        }
        return customer_get($id);
    }

    /** A single COUNT(*) (or similar) value, or null when the table is not there. */
    function offb_scalar(string $sql, array $params): ?int {
        try {
            $s = db()->prepare($sql);
            $s->execute($params);
            return (int)$s->fetchColumn();
        } catch (Throwable $e) {
            return null;
        }
    }

    /** Ids of the users whose customer scope is exactly this one customer. */
    function offb_sole_scope_users(int $customerId): array {
        $s = db()->prepare('SELECT s.user_id FROM user_customer_scopes s WHERE s.customer_id = ?
                              AND NOT EXISTS (SELECT 1 FROM user_customer_scopes o WHERE o.user_id = s.user_id AND o.customer_id <> s.customer_id)');
        $s->execute([$customerId]);
        return array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN));
    }
}

if (!function_exists('offb_dependencies')) {
    /** Everything that depends on the customer, as counts and short lists. Read-only. */
    function offb_dependencies(int $cid): array {
        $fw = db()->prepare('SELECT id, hostname, agent_disabled_at, (agent_api_key IS NOT NULL) AS has_agent_credentials FROM firewalls WHERE customer_id = ? ORDER BY hostname');
        $fw->execute([$cid]);
        $sole = offb_sole_scope_users($cid);
        $in = $sole ? implode(',', array_fill(0, count($sole), '?')) : 'NULL';
        $c = fn(string $sql, array $p = []) => offb_scalar($sql, $p ?: [$cid]);
        return [
            'firewalls'            => $fw->fetchAll(PDO::FETCH_ASSOC),
            'sites'                => $c('SELECT COUNT(*) FROM sites WHERE customer_id = ?'),
            'backups_retained'     => $c('SELECT COUNT(*) FROM backups b JOIN firewalls f ON f.id = b.firewall_id WHERE f.customer_id = ?'),
            'reports'              => $c('SELECT COUNT(*) FROM reports WHERE customer_id = ?'),
            'report_schedules'     => $c('SELECT COUNT(*) FROM report_schedules WHERE customer_id = ? AND enabled = 1'),
            'share_links'          => $c('SELECT COUNT(*) FROM report_shares s JOIN reports r ON r.id = s.report_id WHERE r.customer_id = ? AND s.revoked_at IS NULL AND s.expires_at > NOW()'),
            'integrations'         => $c('SELECT COUNT(*) FROM integration_destinations WHERE customer_id = ? AND enabled = 1'),
            'connect_mappings'     => $c('SELECT COUNT(*) FROM connect_tenant_grants WHERE customer_id = ? AND active = 1'),
            'connect_directory'    => $c('SELECT COUNT(*) FROM connect_directory_links WHERE customer_id = ?'),
            'probes'               => $c('SELECT COUNT(*) FROM customer_probes WHERE customer_id = ? AND enabled = 1'),
            'api_tokens'           => $sole ? $c("SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND user_id IN ({$in})", $sole) : 0,
            'sole_scope_users'     => $sole ? offb_usernames($sole) : [],
            'queued_commands'      => $c("SELECT COUNT(*) FROM firewall_commands c JOIN firewalls f ON f.id = c.firewall_id WHERE f.customer_id = ? AND c.status IN ('pending','sent')"),
            'window_update_jobs'   => $c("SELECT COUNT(*) FROM window_update_jobs j JOIN firewalls f ON f.id = j.firewall_id WHERE f.customer_id = ? AND j.status = 'pending'"),
            'audit_entries'        => $c('SELECT COUNT(*) FROM audit_log WHERE customer_id = ?'),
        ];
    }

    function offb_usernames(array $ids): array {
        $s = db()->prepare('SELECT username FROM users WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ') ORDER BY username');
        $s->execute($ids);
        return $s->fetchAll(PDO::FETCH_COLUMN);
    }
}

if (!function_exists('offb_set_hold')) {
    /** Set or clear the legal hold. Setting needs a reason. */
    function offb_set_hold(int $cid, bool $on, string $reason): array {
        $reason = mb_substr(trim($reason), 0, 255);
        if ($on && mb_strlen($reason) < 5) {
            return ['ok' => false, 'error' => 'A reason of at least 5 characters is required for a legal hold.'];
        }
        db()->prepare('UPDATE customers SET legal_hold = ?, legal_hold_reason = ?, legal_hold_set_by = ?, legal_hold_set_at = NOW() WHERE id = ?')
            ->execute([$on ? 1 : 0, $on ? $reason : null, $_SESSION['username'] ?? audit_cli_username(), $cid]);
        audit_log($on ? 'customer.legal_hold.set' : 'customer.legal_hold.clear', ['object_type' => 'customer', 'object_id' => (string)$cid,
            'customer_id' => $cid, 'message' => $on ? "Legal hold set: {$reason}" : 'Legal hold cleared' . ($reason !== '' ? ": {$reason}" : '')]);
        return ['ok' => true, 'error' => ''];
    }

    function offb_customer_on_hold(?int $cid): bool {
        return $cid !== null && offb_scalar('SELECT legal_hold FROM customers WHERE id = ?', [$cid]) === 1;
    }

    /** Whether the firewall's customer is on legal hold (its firewall row and backups must not be deleted). */
    function offb_firewall_on_hold(int $firewallId): bool {
        return offb_scalar('SELECT COALESCE(MAX(c.legal_hold), 0) FROM firewalls f JOIN customers c ON c.id = f.customer_id WHERE f.id = ?', [$firewallId]) === 1;
    }
}

if (!function_exists('offb_export')) {
    /**
     * The consented export: the customer's inventory and report metadata as JSON, with no secret, key, credential or
     * backup content. Needs explicit consent and a reason; audited.
     *
     * @return array{ok:bool, error:string, json?:string, filename?:string}
     */
    function offb_export(int $cid, bool $consent, string $reason): array {
        $reason = mb_substr(trim($reason), 0, 255);
        if (!$consent || mb_strlen($reason) < 5) {
            return ['ok' => false, 'error' => 'Tick the consent box and give a reason (at least 5 characters) to export.'];
        }
        $q = function (string $sql) use ($cid): array {
            $s = db()->prepare($sql);
            $s->execute([$cid]);
            return $s->fetchAll(PDO::FETCH_ASSOC);
        };
        $data = [
            'format'    => 'opnmanager-customer-export/1',
            'exported_at' => date('c'),
            'exported_by' => $_SESSION['username'] ?? audit_cli_username(),
            'reason'    => $reason,
            'customer'  => $q('SELECT id, name, code, contact_person, email, phone, address, timezone, tags, is_active, created_at FROM customers WHERE id = ?')[0] ?? null,
            'sites'     => $q('SELECT id, name, code, timezone, address, created_at FROM sites WHERE customer_id = ? ORDER BY name'),
            'firewalls' => $q('SELECT id, hostname, site_id, platform_family, platform_edition, platform_os_version, agent_version, wan_ip, lan_ip,
                                      lan_network, lan_netmask, enrolled_at, last_checkin, carp_enabled FROM firewalls WHERE customer_id = ? ORDER BY hostname'),
            'groups'    => $q('SELECT id, name, description FROM firewall_groups WHERE customer_id = ? ORDER BY name'),
            'backups'   => $q('SELECT b.id, b.firewall_id, b.created_at, b.file_size, b.checksum_sha256, b.validated FROM backups b
                                 JOIN firewalls f ON f.id = b.firewall_id WHERE f.customer_id = ? ORDER BY b.id'),
            'reports'   => $q('SELECT id, title, report_type, period_start, period_end, generated_at, html_sha256, pdf_sha256 FROM reports WHERE customer_id = ? ORDER BY id'),
            'report_schedules' => $q('SELECT id, name, report_type, cadence, enabled FROM report_schedules WHERE customer_id = ? ORDER BY id'),
            'note'      => 'Inventory and report metadata only. No credentials, keys, secrets or configuration backup content are included.',
        ];
        audit_log('customer.export', ['object_type' => 'customer', 'object_id' => (string)$cid, 'customer_id' => $cid,
            'message' => "Customer data exported with consent: {$reason}",
            'metadata' => ['firewalls' => count($data['firewalls']), 'reports' => count($data['reports'])]]);
        $slug = trim((string)preg_replace('/[^a-z0-9]+/', '-', strtolower((string)($data['customer']['name'] ?? 'customer'))), '-');
        return ['ok' => true, 'error' => '', 'json' => (string)json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                'filename' => 'customer-export-' . ($slug ?: 'customer') . '-' . date('Ymd') . '.json'];
    }
}

if (!function_exists('offb_run')) {
    /**
     * Run the offboarding steps for a customer in one transaction and store the receipt.
     *
     * @return array{ok:bool, error:string, run_id?:int, receipt?:array}
     */
    function offb_run(int $cid, string $reason, string $confirmName): array {
        $c = offb_customer($cid);
        $reason = mb_substr(trim($reason), 0, 500);
        if ($c === null) {
            return ['ok' => false, 'error' => 'Customer not found.'];
        }
        if ($confirmName !== $c['name'] || mb_strlen($reason) < 10) {
            return ['ok' => false, 'error' => 'Type the customer\'s exact name and give a reason of at least 10 characters.'];
        }
        $actor = $_SESSION['username'] ?? audit_cli_username();
        $note = 'Cancelled: customer offboarded by ' . $actor . ' - ' . $reason;
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $steps = offb_steps($cid, $note, (string)$actor);
            $receipt = ['customer' => ['id' => $cid, 'name' => $c['name']], 'reason' => $reason, 'run_by' => $actor, 'run_at' => date('c'),
                        'retention' => (int)$c['legal_hold'] === 1 ? 'legal hold: deletion is blocked; all history retained'
                                                                    : 'default retention: all history retained; nothing deleted',
                        'steps' => $steps];
            $pdo->prepare('INSERT INTO offboarding_runs (customer_id, customer_name, reason, status, receipt_json, run_by_user_id, run_by_username) VALUES (?,?,?,?,?,?,?)')
                ->execute([$cid, $c['name'], $reason, 'completed', json_encode($receipt, JSON_UNESCAPED_UNICODE), $_SESSION['user_id'] ?? null, $actor]);
            $runId = (int)$pdo->lastInsertId();
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            error_log('OPNMGR: offboarding failed: ' . $e->getMessage());
            audit_log('customer.offboard', ['object_type' => 'customer', 'object_id' => (string)$cid, 'customer_id' => $cid, 'success' => false,
                'message' => 'Offboarding failed; nothing was changed']);
            return ['ok' => false, 'error' => 'Offboarding failed; nothing was changed.'];
        }
        audit_log('customer.offboard', ['object_type' => 'customer', 'object_id' => (string)$cid, 'customer_id' => $cid,
            'message' => "Customer offboarded (receipt #{$runId}): {$reason}",
            'metadata' => ['run_id' => $runId, 'steps' => array_map(fn($s) => [$s['step'], $s['count']], $steps)]]);
        return ['ok' => true, 'error' => '', 'run_id' => $runId, 'receipt' => $receipt];
    }

    /** Each step's statement(s) and how many records it changed. Runs inside offb_run()'s transaction. */
    function offb_steps(int $cid, string $note, string $actor): array {
        $fwIn = 'SELECT id FROM firewalls WHERE customer_id = ?';
        $run = function (string $sql, array $p): int {
            $s = db()->prepare($sql);
            $s->execute($p);
            return $s->rowCount();
        };
        $sole = offb_sole_scope_users($cid);
        $steps = [
            ['drain_commands', 'Queued commands (pending or sent) cancelled with the reason',
                $run("UPDATE firewall_commands SET status = 'cancelled', completed_at = NOW(), result = ? WHERE status IN ('pending','sent') AND firewall_id IN ({$fwIn})", [$note, $cid])],
            ['drain_window_jobs', 'Pending maintenance-window update jobs cancelled',
                $run("UPDATE window_update_jobs SET status = 'cancelled', completed_at = NOW(), result = ? WHERE status = 'pending' AND firewall_id IN ({$fwIn})", [$note, $cid])],
            ['disable_report_schedules', 'Scheduled reports disabled', $run('UPDATE report_schedules SET enabled = 0 WHERE customer_id = ? AND enabled = 1', [$cid])],
            ['revoke_api_tokens', 'API tokens of staff limited to this customer only revoked',
                $sole ? $run('UPDATE api_tokens SET revoked_at = NOW(), revoked_by = ? WHERE revoked_at IS NULL AND user_id IN (' . implode(',', array_fill(0, count($sole), '?')) . ')',
                             array_merge([$_SESSION['user_id'] ?? null], $sole)) : 0],
            ['disable_integrations', 'Integration destinations bound to this customer disabled',
                $run('UPDATE integration_destinations SET enabled = 0 WHERE customer_id = ? AND enabled = 1', [$cid])],
            ['disable_probes', 'Customer probes disabled (their tokens stop working)', $run('UPDATE customer_probes SET enabled = 0 WHERE customer_id = ? AND enabled = 1', [$cid])],
            ['disable_agents', 'Agent access disabled: the agents are refused and cannot fetch or replay queued work',
                $run('UPDATE firewalls SET agent_disabled_at = NOW(), agent_disabled_reason = ?, agent_api_key_pending = NULL, agent_api_secret_pending = NULL,
                             agent_credentials_rotation_requested_at = NULL, wake_agent = 0, update_requested = 0 WHERE customer_id = ? AND agent_disabled_at IS NULL',
                     [mb_substr($note, 0, 255), $cid])],
            ['revoke_share_links', 'Report share links revoked',
                $run('UPDATE report_shares s JOIN reports r ON r.id = s.report_id SET s.revoked_at = NOW(), s.revoked_by = ? WHERE r.customer_id = ? AND s.revoked_at IS NULL', [$actor, $cid])],
            ['disable_connect_mappings', 'Connect tenant grants (customer mappings) deactivated, not deleted',
                $run('UPDATE connect_tenant_grants SET active = 0 WHERE customer_id = ? AND active = 1', [$cid])],
            ['mark_customer', 'Customer marked inactive and offboarded',
                $run('UPDATE customers SET is_active = 0, offboarded_at = NOW(), offboarded_by = ? WHERE id = ? AND (is_active = 1 OR offboarded_at IS NULL)', [$actor, $cid])],
        ];
        $out = array_map(fn($s) => ['step' => $s[0], 'description' => $s[1], 'count' => $s[2], 'result' => $s[2] > 0 ? 'done' : 'nothing to do'], $steps);
        $out[] = ['step' => 'staff_review', 'description' => 'Staff accounts limited to this customer only (not changed; review them)',
                  'count' => count($sole), 'result' => $sole ? 'review: ' . implode(', ', offb_usernames($sole)) : 'none'];
        $out[] = ['step' => 'retained', 'description' => 'Kept for the record: firewalls, sites, backups, reports, audit history, Connect directory links',
                  'count' => 0, 'result' => 'retained'];
        return $out;
    }

    /** One stored receipt, when its customer is in the user's scope. */
    function offb_receipt(int $runId): ?array {
        $s = db()->prepare('SELECT * FROM offboarding_runs WHERE id = ?');
        $s->execute([$runId]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        return ($r && scope_can_customer((int)$r['customer_id'])) ? $r : null;
    }

    function offb_runs(int $cid): array {
        $s = db()->prepare('SELECT id, status, reason, run_by_username, created_at FROM offboarding_runs WHERE customer_id = ? ORDER BY id DESC');
        $s->execute([$cid]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}
