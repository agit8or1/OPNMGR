<?php
/**
 * OPNMGR Bulk Operations
 *
 * Applies one operation across a selected set of firewalls.
 *
 * The catalogue is deliberately narrow. Raw shell is NOT here: "run this shell
 * command on every firewall" must not be a button anyone can reach by
 * accident. It remains a single-firewall, admin-only, explicitly confirmed
 * path in api/queue_command.php.
 *
 * High-risk operations require a typed confirmation phrase, not just a checkbox,
 * because the cost of a mis-click scales with the number of targets.
 *
 * @since 3.16.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/agent_commands.php';
require_once __DIR__ . '/customers.php';
require_once __DIR__ . '/scope.php';

if (!function_exists('bulk_operation_catalog')) {
    /**
     * Operations that may be applied in bulk.
     *
     * 'action' names an entry in the structured command catalogue; operations
     * without one are handled locally on the server (tagging, assignment) and
     * touch no firewall.
     *
     * @return array<string, array>
     */
    function bulk_operation_catalog(): array {
        return [
            // --- safe, agent-side ------------------------------------------
            'check_updates' => [
                'label' => 'Check for updates', 'risk' => 'LOW',
                'action' => 'check_updates', 'capability' => 'update.check',
            ],
            'refresh_health' => [
                'label' => 'Refresh health', 'risk' => 'LOW',
                'action' => 'gateway_status', 'capability' => 'command.diagnostic',
            ],
            'agent_status' => [
                'label' => 'Agent status', 'risk' => 'LOW',
                'action' => 'agent_status', 'capability' => 'command.diagnostic',
            ],
            'backup_config' => [
                'label' => 'Back up configuration', 'risk' => 'LOW',
                'action' => null, 'capability' => 'backup.create', 'handler' => 'bulk_handle_backup',
            ],

            // --- server-side organisation, no firewall contact --------------
            'assign_customer' => [
                'label' => 'Assign to customer', 'risk' => 'LOW',
                'action' => null, 'capability' => 'firewall.manage', 'handler' => 'bulk_handle_assign_customer',
                'params' => ['customer_id'],
            ],
            'assign_site' => [
                'label' => 'Assign to site', 'risk' => 'LOW',
                'action' => null, 'capability' => 'firewall.manage', 'handler' => 'bulk_handle_assign_site',
                'params' => ['site_id'],
            ],
            'set_ring' => [
                'label' => 'Set update ring', 'risk' => 'LOW',
                'action' => null, 'capability' => 'update.schedule', 'handler' => 'bulk_handle_set_ring',
                'params' => ['ring'],
            ],
            'add_tag' => [
                'label' => 'Add tag', 'risk' => 'LOW',
                'action' => null, 'capability' => 'firewall.manage', 'handler' => 'bulk_handle_add_tag',
                'params' => ['tag'],
            ],
            'remove_tag' => [
                'label' => 'Remove tag', 'risk' => 'LOW',
                'action' => null, 'capability' => 'firewall.manage', 'handler' => 'bulk_handle_remove_tag',
                'params' => ['tag'],
            ],

            // --- disruptive -------------------------------------------------
            'agent_update' => [
                'label' => 'Update agent', 'risk' => 'MEDIUM',
                'action' => null, 'capability' => 'agent.update', 'handler' => 'bulk_handle_agent_update',
                'params' => ['override_reason'],
            ],
            'restart_service' => [
                'label' => 'Restart a service', 'risk' => 'MEDIUM',
                'action' => 'service_restart', 'capability' => 'command.operational',
                'params' => ['service'],
            ],
            'install_updates' => [
                'label' => 'Install OPNsense updates', 'risk' => 'HIGH',
                'action' => 'install_updates', 'capability' => 'update.install', 'confirm' => true,
            ],
            'reboot' => [
                'label' => 'Reboot', 'risk' => 'CRITICAL',
                'action' => 'reboot', 'capability' => 'command.privileged', 'confirm' => true,
            ],
        ];
    }
}

if (!function_exists('bulk_requires_confirmation')) {
    /**
     * Whether an operation needs a typed confirmation phrase.
     */
    function bulk_requires_confirmation(string $operation): bool {
        $entry = bulk_operation_catalog()[$operation] ?? null;
        return $entry !== null
            && (!empty($entry['confirm']) || in_array($entry['risk'], ['HIGH', 'CRITICAL'], true));
    }
}

if (!function_exists('bulk_confirmation_phrase')) {
    /**
     * The phrase an operator must type for a high-risk bulk operation.
     *
     * Includes the target count so that confirming a 3-firewall reboot does not
     * also confirm a 300-firewall one.
     */
    function bulk_confirmation_phrase(string $operation, int $count): string {
        return sprintf('%s %d', strtoupper(str_replace('_', ' ', $operation)), $count);
    }
}

if (!function_exists('bulk_execute')) {
    /**
     * Run an operation across a set of firewalls.
     *
     * @param string $operation Catalogue key
     * @param int[]  $firewalls Target ids
     * @param array  $params    Operation parameters
     * @param string $confirm   Typed confirmation, for high-risk operations
     * @return array{ok:bool, error:string, bulk_id:int, queued:int, skipped:int}
     */
    function bulk_execute(string $operation, array $firewalls, array $params = [], string $confirm = ''): array {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'bulk_id' => 0, 'queued' => 0, 'skipped' => 0];

        $catalog = bulk_operation_catalog();
        if (!isset($catalog[$operation])) {
            return $fail('Unknown bulk operation');
        }
        $entry = $catalog[$operation];

        if (!can($entry['capability'])) {
            audit_log('bulk.denied', [
                'success'  => false,
                'message'  => 'Role denied bulk operation ' . $operation,
                'metadata' => ['operation' => $operation, 'capability' => $entry['capability']],
            ]);
            return $fail('Your role does not permit this operation');
        }

        $firewalls = array_values(array_unique(array_filter(array_map('intval', $firewalls))));
        if (!$firewalls) {
            return $fail('Select at least one firewall');
        }

        $max = 200;
        try {
            $stmt = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $stmt->execute(['bulk_max_targets']);
            $v = (int)$stmt->fetchColumn();
            if ($v > 0) { $max = $v; }
        } catch (Throwable $e) { /* default */ }

        if (count($firewalls) > $max) {
            return $fail(sprintf('Too many targets: %d selected, limit is %d', count($firewalls), $max));
        }

        // Every target must be in the user's customer scope. One outside it
        // refuses the whole request rather than quietly running on the rest.
        $outside = bulk_targets_outside_scope($firewalls);
        if ($outside) {
            audit_log('authz.scope_denied', [
                'success'  => false,
                'message'  => sprintf('Bulk %s refused: %d target(s) outside the user\'s customer scope', $operation, count($outside)),
                'metadata' => ['operation' => $operation, 'targets' => $outside],
            ]);
            return $fail(sprintf('%d selected firewall(s) are outside your customer scope; nothing was run', count($outside)));
        }

        // Assignment targets must be in scope too, or a scoped user could move
        // a firewall to (or take one from) another customer.
        if ($operation === 'assign_customer') {
            $cid = (int)($params['customer_id'] ?? 0);
            if ($cid > 0 ? !scope_can_customer($cid) : scope_customer_ids() !== null) {
                return $fail('That customer is outside your customer scope');
            }
        } elseif ($operation === 'assign_site') {
            $sid = (int)($params['site_id'] ?? 0);
            $sc = false;
            if ($sid > 0) {
                $q = db()->prepare('SELECT customer_id FROM sites WHERE id = ?');
                $q->execute([$sid]);
                $sc = $q->fetchColumn();
            }
            if ($sid > 0 ? ($sc === false || !scope_can_customer((int)$sc)) : scope_customer_ids() !== null) {
                return $fail('That site is outside your customer scope');
            }
        }

        // High-risk operations need the phrase, including the count, typed back.
        if (bulk_requires_confirmation($operation)) {
            $expected = bulk_confirmation_phrase($operation, count($firewalls));
            if (!hash_equals($expected, trim($confirm))) {
                return $fail(sprintf('Type "%s" to confirm this operation', $expected));
            }
        }

        // Validate parameters up front, once, rather than per firewall.
        $builtCommand = null;
        if (!empty($entry['action'])) {
            $built = build_structured_command($entry['action'], $params);
            if (!$built['ok']) {
                return $fail($built['error']);
            }
            $builtCommand = $built;
        }

        try {
            db()->prepare(
                'INSERT INTO bulk_operations
                    (operation, parameters, risk_level, target_count, created_by_user_id,
                     created_by_username, created_from_ip)
                 VALUES (?,?,?,?,?,?,?)'
            )->execute([
                $operation,
                $params ? json_encode(audit_scrub_metadata($params)) : null,
                $entry['risk'],
                count($firewalls),
                $_SESSION['user_id'] ?? null,
                $_SESSION['username'] ?? null,
                audit_client_ip(),
            ]);
            $bulkId = (int)db()->lastInsertId();
        } catch (Throwable $e) {
            error_log('OPNMGR: bulk_execute failed to record: ' . $e->getMessage());
            return $fail('Could not record the bulk operation');
        }

        audit_log('bulk.execute', [
            'object_type' => 'bulk_operation',
            'object_id'   => (string)$bulkId,
            'message'     => sprintf('Bulk %s across %d firewall(s)', $entry['label'], count($firewalls)),
            'metadata'    => ['operation' => $operation, 'risk' => $entry['risk'],
                              'targets' => $firewalls, 'parameters' => $params],
        ]);

        $queued = 0;
        $skipped = 0;

        foreach ($firewalls as $fid) {
            [$targetStatus, $detail, $commandId] = bulk_run_target($entry, (int)$fid, $params, $builtCommand, $bulkId);

            db()->prepare(
                'INSERT INTO bulk_operation_targets (bulk_id, firewall_id, status, command_id, detail)
                 VALUES (?,?,?,?,?)'
            )->execute([$bulkId, $fid, $targetStatus, $commandId, $detail !== null ? substr($detail, 0, 255) : null]);

            if ($targetStatus === 'failed' || $targetStatus === 'skipped') {
                $skipped++;
            } else {
                $queued++;
            }
        }

        db()->prepare(
            'UPDATE bulk_operations
                SET succeeded = ?, failed = ?, status = "completed", completed_at = NOW()
              WHERE id = ?'
        )->execute([$queued, $skipped, $bulkId]);

        return ['ok' => true, 'error' => '', 'bulk_id' => $bulkId, 'queued' => $queued, 'skipped' => $skipped];
    }
}

if (!function_exists('bulk_run_target')) {
    /**
     * Run one target of a bulk operation.
     *
     * The customer scope is checked again for each firewall as it runs (3.150.0), in addition to the up-front check of
     * the whole request in bulk_execute(): a target that is outside the user's scope by now is skipped and audited
     * (authz.scope_denied), never run.
     *
     * @return array{0:string, 1:?string, 2:?int} status, detail, command id
     */
    function bulk_run_target(array $entry, int $fid, array $params, ?array $builtCommand, int $bulkId): array {
        if (!scope_can_firewall($fid)) {
            audit_log('authz.scope_denied', [
                'firewall_id' => $fid, 'success' => false,
                'message'     => sprintf('Bulk #%d target outside the user\'s customer scope: skipped', $bulkId),
            ]);
            return ['skipped', 'Outside your customer scope', null];
        }
        try {
            if (!empty($entry['handler']) && function_exists($entry['handler'])) {
                $r = ($entry['handler'])($fid, $params);
                return [$r['ok'] ? 'succeeded' : 'failed', $r['detail'] ?? null, $r['command_id'] ?? null];
            }
            if ($builtCommand !== null) {
                // Parameters were validated once in bulk_execute(); the shell itself is per firewall, because the
                // fleet can mix platforms.
                $perFw = build_structured_command($entry['action'], $params, platform_firewall($fid));
                $q = $perFw['ok'] ? queue_firewall_command(
                    $fid,
                    $perFw['command'],
                    sprintf('Bulk #%d: %s', $bulkId, $builtCommand['label']),
                    ['is_raw' => false, 'action' => $entry['action'], 'risk' => $builtCommand['risk']]
                ) : ['ok' => false, 'error' => $perFw['error']];
                return $q['ok'] ? ['queued', null, $q['command_id']] : ['failed', $q['error'], null];
            }
            return ['skipped', 'No handler for this operation', null];
        } catch (Throwable $e) {
            error_log('OPNMGR: bulk target failed: ' . $e->getMessage());
            return ['failed', 'Internal error', null];
        }
    }
}

if (!function_exists('bulk_targets_outside_scope')) {
    /**
     * Target ids the signed-in user may not act on: outside their customer
     * scope, or (for a scoped user) unknown. Empty for unrestricted users.
     *
     * @param int[] $firewalls
     * @return int[]
     */
    function bulk_targets_outside_scope(array $firewalls): array {
        if (!$firewalls || scope_customer_ids() === null) {
            return [];
        }
        [$sw, $sp] = scope_sql('customer_id');
        $in = implode(',', array_fill(0, count($firewalls), '?'));
        $q = db()->prepare("SELECT id FROM firewalls WHERE id IN ({$in}) AND {$sw}");
        $q->execute(array_merge(array_map('intval', $firewalls), $sp));
        $allowed = array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
        return array_values(array_diff(array_map('intval', $firewalls), $allowed));
    }
}

// ---------------------------------------------------------------------------
// Server-side handlers
// ---------------------------------------------------------------------------

if (!function_exists('bulk_handle_assign_customer')) {
    /** Assign a firewall to a customer. Touches no firewall. */
    function bulk_handle_assign_customer(int $firewallId, array $params): array {
        $r = save_firewall_assignment($firewallId, (int)($params['customer_id'] ?? 0) ?: null, null);
        return ['ok' => $r['ok'], 'detail' => $r['ok'] ? 'assigned' : $r['error']];
    }
}

if (!function_exists('bulk_handle_assign_site')) {
    /** Assign a firewall to a site, which implies its customer. */
    function bulk_handle_assign_site(int $firewallId, array $params): array {
        $r = save_firewall_assignment($firewallId, null, (int)($params['site_id'] ?? 0) ?: null);
        return ['ok' => $r['ok'], 'detail' => $r['ok'] ? 'assigned' : $r['error']];
    }
}

if (!function_exists('bulk_handle_set_ring')) {
    /** Move a firewall between rollout rings. */
    function bulk_handle_set_ring(int $firewallId, array $params): array {
        require_once __DIR__ . '/fleet_updates.php';
        $r = set_update_ring($firewallId, (string)($params['ring'] ?? ''));
        return ['ok' => $r['ok'], 'detail' => $r['ok'] ? 'ring set' : $r['error']];
    }
}

if (!function_exists('bulk_handle_add_tag')) {
    /** Attach a tag, creating it if needed. */
    function bulk_handle_add_tag(int $firewallId, array $params): array {
        $tag = trim((string)($params['tag'] ?? ''));
        if ($tag === '') {
            return ['ok' => false, 'detail' => 'No tag given'];
        }
        try {
            db()->prepare('INSERT IGNORE INTO tags (name) VALUES (?)')->execute([$tag]);
            $stmt = db()->prepare('SELECT id FROM tags WHERE name = ?');
            $stmt->execute([$tag]);
            $tagId = (int)$stmt->fetchColumn();
            if (!$tagId) {
                return ['ok' => false, 'detail' => 'Tag could not be created'];
            }
            db()->prepare('INSERT IGNORE INTO firewall_tags (firewall_id, tag_id) VALUES (?,?)')
                ->execute([$firewallId, $tagId]);
            return ['ok' => true, 'detail' => 'tagged'];
        } catch (Throwable $e) {
            return ['ok' => false, 'detail' => 'Could not add the tag'];
        }
    }
}

if (!function_exists('bulk_handle_remove_tag')) {
    /** Detach a tag. */
    function bulk_handle_remove_tag(int $firewallId, array $params): array {
        $tag = trim((string)($params['tag'] ?? ''));
        try {
            db()->prepare(
                'DELETE ft FROM firewall_tags ft JOIN tags t ON t.id = ft.tag_id
                  WHERE ft.firewall_id = ? AND t.name = ?'
            )->execute([$firewallId, $tag]);
            return ['ok' => true, 'detail' => 'untagged'];
        } catch (Throwable $e) {
            return ['ok' => false, 'detail' => 'Could not remove the tag'];
        }
    }
}

if (!function_exists('bulk_handle_backup')) {
    /** Queue a configuration backup. */
    function bulk_handle_backup(int $firewallId, array $params): array {
        require_once __DIR__ . '/backup_storage.php';
        try {
            $timestamp = date('Y-m-d_H-i-s') . '-' . substr((string)microtime(), 2, 6);
            $filename  = "bulk-backup-{$firewallId}-{$timestamp}.xml";

            db()->prepare(
                'INSERT INTO backups (firewall_id, backup_file, backup_type, created_at)
                 VALUES (?,?,"automated",NOW())'
            )->execute([$firewallId, $filename]);
            $backupId = (int)db()->lastInsertId();

            $q = queue_firewall_command(
                $firewallId,
                build_backup_upload_command($firewallId, $backupId, $filename),
                'Bulk configuration backup',
                ['is_raw' => false, 'action' => 'retrieve_config', 'risk' => 'MEDIUM']
            );
            return ['ok' => $q['ok'], 'detail' => $q['ok'] ? 'queued' : $q['error'],
                    'command_id' => $q['command_id'] ?? null];
        } catch (Throwable $e) {
            return ['ok' => false, 'detail' => 'Could not queue the backup'];
        }
    }
}

if (!function_exists('bulk_handle_agent_update')) {
    /**
     * Queue a verified agent update, by the same rules as the firewall page (agent_manual_update_queue(), 3.150.0):
     * the rollout gate per firewall, an administrator's override reason in $params['override_reason'] (audited per
     * firewall), and the pfSense installer on pfSense firewalls. Before 3.150.0 this ignored the rollout stage.
     */
    function bulk_handle_agent_update(int $firewallId, array $params): array {
        require_once __DIR__ . '/agent_update.php';
        $r = agent_manual_update_queue($firewallId, (string)($params['override_reason'] ?? ''), 'Bulk: ');
        return ['ok' => $r['ok'], 'detail' => $r['ok'] ? ($r['override'] ? 'queued (rollout override)' : 'queued') : $r['error'],
                'command_id' => $r['ok'] ? $r['command_id'] : null];
    }
}

if (!function_exists('bulk_recent')) {
    /** Recent bulk operations for the history table. */
    function bulk_recent(int $limit = 50): array {
        $limit = max(1, min(200, $limit));
        // A scoped user sees only operations whose every target is in scope.
        $where = '';
        $params = [];
        if (scope_customer_ids() !== null) {
            [$sw, $params] = scope_sql('f.customer_id');
            $where = "WHERE NOT EXISTS (SELECT 1 FROM bulk_operation_targets t LEFT JOIN firewalls f ON f.id = t.firewall_id
                                         WHERE t.bulk_id = b.id AND (f.customer_id IS NULL OR NOT ({$sw})))";
        }
        try {
            $stmt = db()->prepare("
                SELECT b.*,
                       (SELECT GROUP_CONCAT(f.hostname SEPARATOR ', ')
                          FROM bulk_operation_targets t JOIN firewalls f ON f.id = t.firewall_id
                         WHERE t.bulk_id = b.id LIMIT 1) AS target_names
                  FROM bulk_operations b
                 {$where}
                 ORDER BY b.created_at DESC
                 LIMIT {$limit}
            ");
            $stmt->execute($params);
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            error_log('OPNMGR: bulk_recent failed: ' . $e->getMessage());
            return [];
        }
    }
}
