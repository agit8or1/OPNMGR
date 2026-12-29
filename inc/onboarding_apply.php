<?php
/**
 * Guided MSP onboarding: applying, cancelling and rolling back a batch (docs/ONBOARDING.md).
 *
 * Apply re-validates the batch against the current state first and refuses while any row is invalid or in conflict.
 * It then creates the customers and sites the batch names, assigns each matched firewall (only one that belongs to
 * no customer yet, or to this customer without a site) and adds device group memberships - all in one transaction,
 * recording on each row exactly what it created or changed. A row whose target is already in place is "unchanged",
 * so applying an equivalent batch again changes nothing.
 *
 * Rollback undoes only what the batch recorded, in reverse: group memberships it added, assignments it made (only
 * while the firewall is still where the batch put it), then sites and customers it created (only while nothing else
 * refers to them and no legal hold applies). Anything it keeps is listed with the reason. Earlier history -
 * customers, sites, assignments and audit entries that existed before the batch - is never touched, and the batch
 * and its rows are kept as the record.
 *
 * Nothing here sends anything to a firewall.
 */

require_once __DIR__ . '/onboarding.php';

if (!function_exists('ob_apply')) {
    /** @return array{ok:bool, error:string, summary?:array} */
    function ob_apply(int $batchId): array {
        $b = ob_batch_get($batchId);
        if ($b === null) {
            return ['ok' => false, 'error' => 'Batch not found.'];
        }
        if ($b['status'] !== 'draft') {
            return ['ok' => false, 'error' => 'Only a draft batch can be applied (this one is ' . $b['status'] . ').'];
        }
        $stored = ob_batch_rows($batchId);
        $input = [];
        foreach ($stored as $s) {
            $input[(int)$s['line_no']] = $s['input'];
        }
        $fresh = ob_validate_all($input);
        $blocking = count(array_filter($fresh, fn($r) => in_array($r['status'], ['invalid', 'conflict'], true)));
        if ($blocking > 0) {
            ob_refresh_rows($stored, $fresh);
            return ['ok' => false, 'error' => "{$blocking} row(s) are invalid or in conflict. Correct the file and import it again, or cancel this batch."];
        }
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $created = ['customers' => [], 'sites' => []];
            foreach ($fresh as $i => $r) {
                $res = $r['status'] === 'duplicate' ? ['status' => 'duplicate'] : ob_apply_row($r, $created, $batchId);
                ob_save_applied_row((int)$stored[$i]['id'], $r, $res);
            }
            $summary = ob_summarise(array_map(fn($s) => ['status' => $s], ob_row_statuses($batchId)));
            $pdo->prepare("UPDATE onboarding_batches SET status = 'applied', applied_at = NOW(), applied_by = ?, summary_json = ? WHERE id = ? AND status = 'draft'")
                ->execute([$_SESSION['username'] ?? audit_cli_username(), json_encode($summary), $batchId]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            error_log('OPNMGR: onboarding apply failed: ' . $e->getMessage());
            return ['ok' => false, 'error' => 'The batch could not be applied; nothing was changed.'];
        }
        audit_log('onboarding.apply', ['object_type' => 'onboarding_batch', 'object_id' => (string)$batchId,
            'message' => "Onboarding batch #{$batchId} applied", 'metadata' => ['summary' => $summary]]);
        return ['ok' => true, 'error' => '', 'summary' => $summary];
    }

    /** Store re-validation results on the rows of a batch that could not be applied. */
    function ob_refresh_rows(array $stored, array $fresh): void {
        foreach ($fresh as $i => $r) {
            db()->prepare('UPDATE onboarding_rows SET status = ?, messages_json = ?, customer_id = ?, site_id = ?, firewall_id = ? WHERE id = ?')
                ->execute([$r['status'], json_encode($r['messages'], JSON_UNESCAPED_UNICODE), $r['customer_id'], $r['site_id'], $r['firewall_id'], (int)$stored[$i]['id']]);
        }
    }

    function ob_row_statuses(int $batchId): array {
        $s = db()->prepare('SELECT status FROM onboarding_rows WHERE batch_id = ?');
        $s->execute([$batchId]);
        return $s->fetchAll(PDO::FETCH_COLUMN);
    }

    /**
     * Apply one valid row inside the caller's transaction.
     *
     * @param array $created customers (lower name => id) and sites ("cid|lower name" => id) created by this batch so far
     * @return array{status:string, customer_id:int, site_id:int, customer_created:int, site_created:int,
     *               assignment_made:int, previous_customer_id:?int, previous_site_id:?int, group_added:int}
     */
    function ob_apply_row(array $r, array &$created, int $batchId): array {
        $res = ['customer_created' => 0, 'site_created' => 0, 'assignment_made' => 0, 'previous_customer_id' => null,
                'previous_site_id' => null, 'group_added' => 0];
        $customerId = $r['customer_id'] ?? ob_create_customer($r, $created, $res, $batchId);
        $res['customer_id'] = $customerId;
        $siteId = $r['site_id'] ?? ob_create_site($r, $customerId, $created, $res, $batchId);
        $res['site_id'] = $siteId;
        if ($r['firewall_id'] !== null) {
            ob_assign_firewall($r, $res, $batchId);
            if ($r['group_id'] !== null) {
                $g = db()->prepare('INSERT IGNORE INTO firewall_group_members (group_id, firewall_id, added_by) VALUES (?,?,?)');
                $g->execute([$r['group_id'], $r['firewall_id'], $_SESSION['user_id'] ?? null]);
                $res['group_added'] = $g->rowCount() === 1 ? 1 : 0;
            }
        }
        $changed = $res['customer_created'] + $res['site_created'] + $res['assignment_made'] + $res['group_added'];
        $res['status'] = $changed > 0 ? 'applied' : 'unchanged';
        return $res;
    }

    function ob_create_customer(array $r, array &$created, array &$res, int $batchId): int {
        if (isset($created['customers'][$r['customer_lower']])) {
            return $created['customers'][$r['customer_lower']];
        }
        db()->prepare('INSERT INTO customers (name, timezone, is_active) VALUES (?, ?, 1)')->execute([$r['customer_name'], $r['timezone']]);
        $id = (int)db()->lastInsertId();
        $created['customers'][$r['customer_lower']] = $id;
        $res['customer_created'] = 1;
        audit_log('customer.create', ['object_type' => 'customer', 'object_id' => (string)$id, 'customer_id' => $id,
            'message' => "Customer created by onboarding batch #{$batchId}: {$r['customer_name']}"]);
        return $id;
    }

    function ob_create_site(array $r, int $customerId, array &$created, array &$res, int $batchId): int {
        $key = $customerId . '|' . ob_name_lower($r['site_name']);
        if (isset($created['sites'][$key])) {
            return $created['sites'][$key];
        }
        db()->prepare('INSERT INTO sites (customer_id, name, timezone) VALUES (?, ?, ?)')->execute([$customerId, $r['site_name'], $r['timezone']]);
        $id = (int)db()->lastInsertId();
        $created['sites'][$key] = $id;
        $res['site_created'] = 1;
        audit_log('site.create', ['object_type' => 'site', 'object_id' => (string)$id, 'customer_id' => $customerId, 'site_id' => $id,
            'message' => "Site created by onboarding batch #{$batchId}: {$r['site_name']}"]);
        return $id;
    }

    /** Assign the firewall unless it is already in place. Throws when it moved since validation (the batch rolls back). */
    function ob_assign_firewall(array $r, array &$res, int $batchId): void {
        $s = db()->prepare('SELECT customer_id, site_id FROM firewalls WHERE id = ? FOR UPDATE');
        $s->execute([$r['firewall_id']]);
        $cur = $s->fetch(PDO::FETCH_ASSOC);
        $cc = $cur && $cur['customer_id'] !== null ? (int)$cur['customer_id'] : null;
        $cs = $cur && $cur['site_id'] !== null ? (int)$cur['site_id'] : null;
        if ($cc === $res['customer_id'] && $cs === $res['site_id']) {
            return;
        }
        if (!$cur || ($cc !== null && ($cc !== $res['customer_id'] || $cs !== null))) {
            throw new RuntimeException('firewall moved since validation');
        }
        $name = ob_customer_name($res['customer_id']);
        db()->prepare('UPDATE firewalls SET customer_id = ?, site_id = ?, customer_name = ?, customer_group = ? WHERE id = ?')
            ->execute([$res['customer_id'], $res['site_id'], $name, $name, $r['firewall_id']]);
        $res['assignment_made'] = 1;
        $res['previous_customer_id'] = $cc;
        $res['previous_site_id'] = $cs;
        audit_log('firewall.assign', ['object_type' => 'firewall', 'object_id' => (string)$r['firewall_id'], 'firewall_id' => $r['firewall_id'],
            'customer_id' => $res['customer_id'], 'site_id' => $res['site_id'],
            'message' => "Firewall assigned to {$name} / {$r['site_name']} by onboarding batch #{$batchId}"]);
    }

    function ob_customer_name(?int $id): string {
        if ($id === null) {
            return '';
        }
        $s = db()->prepare('SELECT name FROM customers WHERE id = ?');
        $s->execute([$id]);
        return (string)$s->fetchColumn();
    }

    function ob_save_applied_row(int $rowId, array $r, array $res): void {
        $status = $res['status'];
        if ($status === 'duplicate') {
            db()->prepare('UPDATE onboarding_rows SET status = ?, messages_json = ? WHERE id = ?')
                ->execute([$status, json_encode($r['messages'], JSON_UNESCAPED_UNICODE), $rowId]);
            return;
        }
        $msgs = $r['messages'];
        $msgs[] = ['level' => 'info', 'text' => $status === 'applied' ? 'Applied.' : 'Already in place; nothing changed.'];
        db()->prepare('UPDATE onboarding_rows SET status = ?, messages_json = ?, customer_id = ?, customer_created = ?, site_id = ?, site_created = ?,
                       firewall_id = ?, group_id = ?, group_added = ?, assignment_made = ?, previous_customer_id = ?, previous_site_id = ? WHERE id = ?')
            ->execute([$status, json_encode($msgs, JSON_UNESCAPED_UNICODE), $res['customer_id'], $res['customer_created'], $res['site_id'],
                       $res['site_created'], $r['firewall_id'], $r['group_id'], $res['group_added'], $res['assignment_made'],
                       $res['previous_customer_id'], $res['previous_site_id'], $rowId]);
    }
}

if (!function_exists('ob_cancel')) {
    /** Cancel a draft: nothing was applied, so nothing outside the onboarding tables changes. */
    function ob_cancel(int $batchId, string $reason): array {
        $b = ob_batch_get($batchId);
        if ($b === null) {
            return ['ok' => false, 'error' => 'Batch not found.'];
        }
        if ($b['status'] !== 'draft') {
            return ['ok' => false, 'error' => 'Only a draft batch can be cancelled; roll back an applied batch instead.'];
        }
        $reason = mb_substr(trim($reason), 0, 255);
        db()->prepare("UPDATE onboarding_batches SET status = 'cancelled', cancelled_at = NOW(), cancelled_by = ?, cancel_reason = ? WHERE id = ? AND status = 'draft'")
            ->execute([$_SESSION['username'] ?? audit_cli_username(), $reason !== '' ? $reason : null, $batchId]);
        db()->prepare("UPDATE onboarding_rows SET status = 'cancelled' WHERE batch_id = ?")->execute([$batchId]);
        audit_log('onboarding.cancel', ['object_type' => 'onboarding_batch', 'object_id' => (string)$batchId,
            'message' => "Onboarding batch #{$batchId} cancelled" . ($reason !== '' ? ": {$reason}" : '')]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('ob_rollback')) {
    /**
     * Undo what an applied batch created. Returns what was undone and what was kept, with reasons.
     *
     * @return array{ok:bool, error:string, undone?:array, kept?:array}
     */
    function ob_rollback(int $batchId, string $reason): array {
        $b = ob_batch_get($batchId);
        if ($b === null) {
            return ['ok' => false, 'error' => 'Batch not found.'];
        }
        $reason = mb_substr(trim($reason), 0, 255);
        if ($b['status'] !== 'applied' || $reason === '') {
            return ['ok' => false, 'error' => $b['status'] !== 'applied' ? 'Only an applied batch can be rolled back.' : 'A reason is required.'];
        }
        $rows = array_reverse(ob_batch_rows($batchId));
        $log = ['undone' => [], 'kept' => []];
        $pdo = db();
        $pdo->beginTransaction();
        try {
            foreach ($rows as $r) {
                ob_undo_row_links($r, $log);
            }
            ob_undo_created($rows, $log);
            $pdo->prepare("UPDATE onboarding_rows SET status = 'rolled_back' WHERE batch_id = ? AND status = 'applied'")->execute([$batchId]);
            $pdo->prepare("UPDATE onboarding_batches SET status = 'rolled_back', rolled_back_at = NOW(), rolled_back_by = ?, rollback_json = ? WHERE id = ? AND status = 'applied'")
                ->execute([$_SESSION['username'] ?? audit_cli_username(), json_encode($log + ['reason' => $reason], JSON_UNESCAPED_UNICODE), $batchId]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            error_log('OPNMGR: onboarding rollback failed: ' . $e->getMessage());
            return ['ok' => false, 'error' => 'The rollback failed; nothing was changed.'];
        }
        audit_log('onboarding.rollback', ['object_type' => 'onboarding_batch', 'object_id' => (string)$batchId,
            'message' => sprintf('Onboarding batch #%d rolled back: %d undone, %d kept. %s', $batchId, count($log['undone']), count($log['kept']), $reason),
            'metadata' => $log]);
        return ['ok' => true, 'error' => ''] + $log;
    }

    /** Group membership and firewall assignment recorded on one row, undone only while still as the batch left them. */
    function ob_undo_row_links(array $r, array &$log): void {
        $fw = (int)$r['firewall_id'];
        if ((int)$r['group_added'] === 1) {
            $d = db()->prepare('DELETE FROM firewall_group_members WHERE group_id = ? AND firewall_id = ?');
            $d->execute([(int)$r['group_id'], $fw]);
            $log[$d->rowCount() ? 'undone' : 'kept'][] = ['what' => 'group_member', 'group_id' => (int)$r['group_id'], 'firewall_id' => $fw]
                + ($d->rowCount() ? [] : ['why' => 'already removed']);
        }
        if ((int)$r['assignment_made'] !== 1) {
            return;
        }
        $prev = $r['previous_customer_id'] === null ? null : (int)$r['previous_customer_id'];
        $prevName = ob_customer_name($prev);
        $u = db()->prepare('UPDATE firewalls SET customer_id = ?, site_id = ?, customer_name = ?, customer_group = ? WHERE id = ? AND customer_id <=> ? AND site_id <=> ?');
        $u->execute([$prev, $r['previous_site_id'], $prevName, $prevName, $fw, $r['customer_id'], $r['site_id']]);
        if ($u->rowCount() === 1) {
            $log['undone'][] = ['what' => 'assignment', 'firewall_id' => $fw, 'restored_customer_id' => $prev, 'restored_site_id' => $r['previous_site_id']];
            audit_log('firewall.assign', ['object_type' => 'firewall', 'object_id' => (string)$fw, 'firewall_id' => $fw, 'customer_id' => $prev,
                'message' => 'Assignment undone by onboarding rollback of batch #' . (int)$r['batch_id']]);
        } else {
            $log['kept'][] = ['what' => 'assignment', 'firewall_id' => $fw, 'why' => 'the firewall was reassigned after the batch'];
        }
    }

    /** Sites, then customers, that the batch created - deleted only when nothing else refers to them. */
    function ob_undo_created(array $rows, array &$log): void {
        foreach ($rows as $r) {
            if ((int)$r['site_created'] === 1) {
                $why = ob_site_in_use((int)$r['site_id']);
                if ($why === null) {
                    db()->prepare('DELETE FROM sites WHERE id = ?')->execute([(int)$r['site_id']]);
                    $log['undone'][] = ['what' => 'site', 'site_id' => (int)$r['site_id'], 'name' => $r['site_name']];
                } else {
                    $log['kept'][] = ['what' => 'site', 'site_id' => (int)$r['site_id'], 'why' => $why];
                }
            }
        }
        foreach ($rows as $r) {
            if ((int)$r['customer_created'] === 1) {
                $why = ob_customer_in_use((int)$r['customer_id']);
                if ($why === null) {
                    db()->prepare('DELETE FROM customers WHERE id = ?')->execute([(int)$r['customer_id']]);
                    $log['undone'][] = ['what' => 'customer', 'customer_id' => (int)$r['customer_id'], 'name' => $r['customer_name']];
                    audit_log('customer.delete', ['object_type' => 'customer', 'object_id' => (string)$r['customer_id'], 'customer_id' => (int)$r['customer_id'],
                        'message' => 'Customer removed by onboarding rollback of batch #' . (int)$r['batch_id'] . ': ' . $r['customer_name']]);
                } else {
                    $log['kept'][] = ['what' => 'customer', 'customer_id' => (int)$r['customer_id'], 'why' => $why];
                }
            }
        }
    }

    /** Why a site must stay, or null when nothing refers to it. */
    function ob_site_in_use(int $siteId): ?string {
        $checks = ['firewalls assigned' => 'SELECT COUNT(*) FROM firewalls WHERE site_id = ?',
                   'reports or schedules' => "SELECT (SELECT COUNT(*) FROM reports WHERE report_type = 'site' AND scope_id = ?) + (SELECT COUNT(*) FROM report_schedules WHERE report_type = 'site' AND scope_id = ?)"];
        return ob_first_reference($checks, $siteId);
    }

    /** Why a customer must stay (legal hold, or anything referring to it), or null. */
    function ob_customer_in_use(int $customerId): ?string {
        $hold = db()->prepare('SELECT legal_hold FROM customers WHERE id = ?');
        $hold->execute([$customerId]);
        if ((int)$hold->fetchColumn() === 1) {
            return 'legal hold';
        }
        $checks = [];
        foreach (['firewalls', 'sites', 'reports', 'report_schedules', 'integration_destinations', 'firewall_groups', 'onboarding_blueprints',
                  'connect_tenant_grants', 'connect_directory_links', 'customer_probes', 'user_customer_scopes', 'security_manual_entries'] as $t) {
            $checks[str_replace('_', ' ', $t)] = "SELECT COUNT(*) FROM {$t} WHERE customer_id = ?";
        }
        return ob_first_reference($checks, $customerId);
    }

    /** First check that finds a reference (an unreadable table also counts: keep rather than guess). */
    function ob_first_reference(array $checks, int $id): ?string {
        foreach ($checks as $label => $sql) {
            try {
                $s = db()->prepare($sql);
                $s->execute(array_fill(0, substr_count($sql, '?'), $id));
                if ((int)$s->fetchColumn() > 0) {
                    return "in use ({$label})";
                }
            } catch (Throwable $e) {
                return "could not check {$label}";
            }
        }
        return null;
    }
}
