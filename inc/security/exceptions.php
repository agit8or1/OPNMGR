<?php
/**
 * Security exceptions across features (3.105.0, roadmap seccenter.exceptions).
 *
 * Exceptions are recorded where each feature needs them; this module reads them as one list and withdraws them
 * through each feature's own function, so precedence and audit stay with the feature:
 *   profile    a security profile protection (or a template object) turned off on one firewall    policy_exceptions
 *   exposure   an exposure finding accepted as a risk on one firewall                                exposure_accepted_risks
 *   allow      an address on the manual allow list (global or one customer); it is never blocked   security_manual_entries
 *
 * Precedence, as enforced by the features: an allow entry is subtracted from every IP reputation list; an emergency
 * block still applies (it reports the allow entry as a conflict when placed); a profile exception removes that protection from the
 * firewall's next plan; an accepted exposure risk stops counting toward the score but stays listed.
 */

if (!function_exists('security_exception_sources')) {
    function security_exception_sources(): array
    {
        return ['profile' => 'Protection turned off', 'exposure' => 'Accepted risk', 'allow' => 'Allowed address'];
    }

    /** Days before expiry at which an exception counts as expiring soon. */
    function security_exception_soon_days(): int
    {
        return 14;
    }

    /**
     * All exceptions, newest first.
     * @param array $opts firewall_ids (int[]|null: null = every firewall), customer_ids (int[]|null: null = every customer,
     *                    also includes global allow entries), include_global (bool, default true), state (active|expiring|
     *                    ended|all; default all), source (''|profile|exposure|allow), limit
     * @return list<array{source:string, id:int, firewall_id:?int, hostname:string, customer_id:?int, customer:string,
     *                    what:string, detail:string, reason:string, owner:string, expires_at:?string, created_by:string,
     *                    created_at:string, ended_at:?string, ended_by:string, state:string}>
     */
    function security_exceptions_list(array $opts = []): array
    {
        $fwIds = $opts['firewall_ids'] ?? null;
        $custIds = $opts['customer_ids'] ?? null;
        $global = $opts['include_global'] ?? true;
        $source = (string)($opts['source'] ?? '');
        $limit = max(1, min(2000, (int)($opts['limit'] ?? 500)));
        $rows = [];
        $fwFilter = function (string $col) use ($fwIds): array {
            if ($fwIds === null) { return ['1=1', []]; }
            $fwIds = array_values(array_unique(array_map('intval', $fwIds)));
            if (!$fwIds) { return ['0=1', []]; }
            return [$col . ' IN (' . implode(',', array_fill(0, count($fwIds), '?')) . ')', $fwIds];
        };

        if ($source === '' || $source === 'profile') {
            [$w, $p] = $fwFilter('e.firewall_id');
            $q = db()->prepare("SELECT e.*, f.hostname, f.customer_id, c.name AS customer, t.name AS template_name, t.managed_by
                                  FROM policy_exceptions e JOIN firewalls f ON f.id = e.firewall_id
                                  LEFT JOIN customers c ON c.id = f.customer_id LEFT JOIN policy_templates t ON t.id = e.template_id
                                 WHERE {$w} ORDER BY e.id DESC LIMIT {$limit}");
            $q->execute($p);
            $catalog = function_exists('security_protection_catalog') ? security_protection_catalog() : [];
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $key = (string)$r['object_key'];
                $label = $key === '*' ? 'Whole template' : ($catalog[$key]['label'] ?? ucfirst(str_replace('_', ' ', $key)));
                $rows[] = security_exception_row('profile', $r, $label, (string)($r['template_name'] ?? ('template #' . $r['template_id'])));
            }
        }
        if ($source === '' || $source === 'exposure') {
            [$w, $p] = $fwFilter('a.firewall_id');
            $q = db()->prepare("SELECT a.*, f.hostname, f.customer_id, c.name AS customer FROM exposure_accepted_risks a
                                  JOIN firewalls f ON f.id = a.firewall_id LEFT JOIN customers c ON c.id = f.customer_id
                                 WHERE {$w} ORDER BY a.id DESC LIMIT {$limit}");
            $q->execute($p);
            $checks = function_exists('exposure_checks') ? exposure_checks() : [];
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $rows[] = security_exception_row('exposure', $r, (string)($checks[$r['finding_key']]['title'] ?? $r['finding_key']), 'Exposure score');
            }
        }
        if ($source === '' || $source === 'allow') {
            $w = []; $p = [];
            if ($custIds !== null) {
                $custIds = array_values(array_unique(array_map('intval', $custIds)));
                $w[] = $custIds ? 'm.customer_id IN (' . implode(',', array_fill(0, count($custIds), '?')) . ')' : '0=1';
                $p = $custIds;
            } else {
                $w[] = 'm.customer_id IS NOT NULL';
            }
            if ($global) { $w = ['(' . $w[0] . ' OR m.customer_id IS NULL)']; }
            $q = db()->prepare("SELECT m.*, c.name AS customer FROM security_manual_entries m LEFT JOIN customers c ON c.id = m.customer_id
                                 WHERE m.list_kind = 'allow' AND " . implode(' AND ', $w) . " ORDER BY m.id DESC LIMIT {$limit}");
            $q->execute($p);
            foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $r['owner'] = (string)($r['ticket'] ?? '') !== '' ? 'ticket ' . $r['ticket'] : '';
                $row = security_exception_row('allow', $r, (string)$r['value'], $r['customer_id'] === null ? 'All customers' : 'Customer allow list');
                $row['firewall_id'] = null;
                $row['hostname'] = '';
                $rows[] = $row;
            }
        }

        $state = (string)($opts['state'] ?? 'all');
        if ($state !== 'all') {
            $rows = array_values(array_filter($rows, fn($r) => $state === 'active' ? in_array($r['state'], ['active', 'expiring'], true) : $r['state'] === $state));
        }
        usort($rows, fn($a, $b) => strcmp($b['created_at'], $a['created_at']) ?: $b['id'] <=> $a['id']);
        return array_slice($rows, 0, $limit);
    }

    /** @internal */
    function security_exception_row(string $source, array $r, string $what, string $detail): array
    {
        $now = time();
        $exp = $r['expires_at'] ?? null;
        $expTs = $exp ? strtotime((string)$exp) : null;
        if (!empty($r['revoked_at'])) {
            $state = 'ended';
        } elseif ($expTs !== null && $expTs <= $now) {
            $state = 'ended';
        } elseif ($expTs !== null && $expTs - $now <= security_exception_soon_days() * 86400) {
            $state = 'expiring';
        } else {
            $state = 'active';
        }
        return [
            'source' => $source, 'id' => (int)$r['id'],
            'firewall_id' => isset($r['firewall_id']) ? (int)$r['firewall_id'] : null, 'hostname' => (string)($r['hostname'] ?? ''),
            'customer_id' => $r['customer_id'] !== null && $r['customer_id'] !== '' ? (int)$r['customer_id'] : null, 'customer' => (string)($r['customer'] ?? ''),
            'what' => $what, 'detail' => $detail, 'reason' => (string)($r['reason'] ?? ''), 'owner' => (string)($r['owner'] ?? ''),
            'expires_at' => $exp ? (string)$exp : null, 'created_by' => (string)($r['created_by'] ?? ''), 'created_at' => (string)($r['created_at'] ?? ''),
            'ended_at' => !empty($r['revoked_at']) ? (string)$r['revoked_at'] : ($state === 'ended' ? (string)$exp : null),
            'ended_by' => !empty($r['revoked_at']) ? (string)($r['revoked_by'] ?? '') : ($state === 'ended' ? 'expired' : ''),
            'state' => $state,
        ];
    }

    /** Capability needed to withdraw an exception of this source. */
    function security_exception_capability(string $source): string
    {
        return ['profile' => 'security.profiles', 'exposure' => 'security.exposure_accept', 'allow' => 'security.lists'][$source] ?? 'security.manage';
    }

    /**
     * Withdraw one exception through its feature (scope-checked here; the caller checks the capability).
     * @return array{ok:bool, error:string}
     */
    function security_exception_withdraw(string $source, int $id, string $actor): array
    {
        $fwOf = function (string $table) use ($id): ?int {
            $q = db()->prepare("SELECT firewall_id FROM {$table} WHERE id = ? AND revoked_at IS NULL");
            $q->execute([$id]);
            $f = $q->fetchColumn();
            return $f === false ? null : (int)$f;
        };
        switch ($source) {
            case 'profile':
                $f = $fwOf('policy_exceptions');
                if ($f === null || (function_exists('scope_can_firewall') && !scope_can_firewall($f))) { return ['ok' => false, 'error' => 'Exception not found']; }
                $r = policy_exception_revoke($id);
                return ['ok' => $r['ok'], 'error' => (string)($r['error'] ?? '')];
            case 'exposure':
                $f = $fwOf('exposure_accepted_risks');
                if ($f === null || (function_exists('scope_can_firewall') && !scope_can_firewall($f))) { return ['ok' => false, 'error' => 'Exception not found']; }
                $r = exposure_accept_revoke($id);
                if ($r['ok'] && function_exists('exposure_store')) {
                    try { exposure_store($f); } catch (Throwable $e) { /* the next scheduled assessment picks it up */ }
                }
                return ['ok' => $r['ok'], 'error' => (string)($r['error'] ?? '')];
            case 'allow':
                $q = db()->prepare("SELECT list_kind FROM security_manual_entries WHERE id = ?");
                $q->execute([$id]);
                if ($q->fetchColumn() !== 'allow') { return ['ok' => false, 'error' => 'Exception not found']; }
                $r = security_manual_revoke($id, $actor);
                return ['ok' => $r['ok'], 'error' => (string)($r['error'] ?? '')];
        }
        return ['ok' => false, 'error' => 'Unknown exception type'];
    }
}
