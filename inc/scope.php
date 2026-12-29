<?php
/**
 * OPNMGR staff access scopes.
 *
 * Roles (inc/permissions.php) say what a user may do; scopes say to which
 * customers. A user with no rows in user_customer_scopes is unrestricted,
 * which is how every account behaved before 3.79. Admins are always
 * unrestricted. Firewalls with no customer are visible only to unrestricted
 * users.
 *
 * Every module that shows or sends customer data (reports, integrations,
 * VPN topology, templates) filters through here rather than re-deriving it.
 *
 * @since 3.79.0
 */

require_once __DIR__ . '/staff_roles.php';

if (!function_exists('scope_customer_ids')) {
    /**
     * Customer ids the current user may access, or null for "all".
     * CLI and system contexts (no session) are unrestricted.
     */
    function scope_customer_ids(?int $userId = null): ?array {
        $userId = $userId ?? (isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null);
        if ($userId === null) {
            return null;
        }
        $self = $userId === (int)($_SESSION['user_id'] ?? -1);
        if ($self && (($_SESSION['role'] ?? '') === 'admin')) {
            return null;
        }
        $cache = &$GLOBALS['OPNMGR_SCOPE_CACHE'];
        $cache = is_array($cache) ? $cache : [];
        if (!array_key_exists($userId, $cache)) {
            // A retired ('customer') or unknown-role account sees no customer at all, never "all": it has no
            // user_customer_scopes rows, which for staff would mean unrestricted (3.150.0, staff only). The role is read
            // from the database for any user other than the signed-in staff member.
            if (($self && isset($_SESSION['role']) && !opnmgr_is_staff_role($_SESSION['role'])) || (!$self && scope_user_is_retired($userId))) {
                return $cache[$userId] = [];
            }
            try {
                $s = db()->prepare('SELECT customer_id FROM user_customer_scopes WHERE user_id = ?');
                $s->execute([$userId]);
                $ids = array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN));
                $cache[$userId] = $ids ? $ids : null;
            } catch (Throwable $e) {
                // Fail closed: an unreadable scope table must not widen access.
                $cache[$userId] = [];
            }
        }
        return $cache[$userId];
    }
}

if (!function_exists('scope_user_is_retired')) {
    /**
     * Whether a user id is an account whose role is not a staff role (a retired 'customer' role or an unknown one). A
     * missing user is unchanged from before (its scope rows decide). A database error answers true, so the caller fails
     * closed.
     */
    function scope_user_is_retired(int $userId): bool {
        try {
            $s = db()->prepare('SELECT role FROM users WHERE id = ?');
            $s->execute([$userId]);
            $role = $s->fetchColumn();
            return $role !== false && !opnmgr_is_staff_role($role);
        } catch (Throwable $e) {
            return true;
        }
    }
}

if (!function_exists('scope_cache_forget')) {
    /** Drop the per-request scope cache, after this request changed a user's scope rows. */
    function scope_cache_forget(): void {
        $GLOBALS['OPNMGR_SCOPE_CACHE'] = [];
    }
}

if (!function_exists('scope_can_customer')) {
    function scope_can_customer(?int $customerId, ?int $userId = null): bool {
        $ids = scope_customer_ids($userId);
        if ($ids === null) {
            return true;
        }
        return $customerId !== null && in_array($customerId, $ids, true);
    }
}

if (!function_exists('scope_can_firewall')) {
    function scope_can_firewall(int $firewallId, ?int $userId = null): bool {
        if (scope_customer_ids($userId) === null) {
            return true;
        }
        $s = db()->prepare('SELECT customer_id FROM firewalls WHERE id = ?');
        $s->execute([$firewallId]);
        $c = $s->fetchColumn();
        return $c !== false && $c !== null && scope_can_customer((int)$c, $userId);
    }
}

if (!function_exists('scope_sql')) {
    /**
     * SQL condition restricting a customer_id column to the user's scope.
     * Returns [sql, params]; "1=1" when unrestricted.
     *
     *   [$w, $p] = scope_sql('f.customer_id');
     *   db()->prepare("SELECT ... WHERE $w")->execute($p);
     */
    function scope_sql(string $column, ?int $userId = null): array {
        $ids = scope_customer_ids($userId);
        if ($ids === null) {
            return ['1=1', []];
        }
        if (!$ids) {
            return ['1=0', []];
        }
        return [$column . ' IN (' . implode(',', array_fill(0, count($ids), '?')) . ')', $ids];
    }
}

if (!function_exists('require_firewall_scope')) {
    /**
     * Stop the request unless the signed-in user's customer scope covers this
     * firewall. Pages that take a firewall id from the request call this after
     * their role check, so a technician scoped to one customer cannot reach
     * another customer's firewall by changing the id.
     *
     * @since 3.81.3
     */
    function require_firewall_scope(int $firewallId): void {
        if ($firewallId > 0 && scope_can_firewall($firewallId)) {
            return;
        }
        if (function_exists('audit_log')) {
            audit_log('authz.scope_denied', [
                'firewall_id' => $firewallId,
                'success'     => false,
                'message'     => 'Firewall outside the user\'s customer scope',
            ]);
        }
        http_response_code(404);
        $wantsJson = str_contains($_SERVER['REQUEST_URI'] ?? '', '/api/')
            || str_contains($_SERVER['REQUEST_URI'] ?? '', '/ajax/')
            || str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json');
        if ($wantsJson) {
            header('Content-Type: application/json');
            echo json_encode(['success' => false, 'error' => 'Firewall not found']);
        } else {
            echo 'Firewall not found';
        }
        exit;
    }
}

if (!function_exists('scope_firewall_denied')) {
    /**
     * For endpoints that look a record up by its own id (a backup, a queued
     * command) and must answer "not found" for another customer's record
     * exactly as for one that does not exist. True when the firewall is
     * outside the signed-in user's scope; the denial is audited like
     * require_firewall_scope() does.
     *
     */
    function scope_firewall_denied(int $firewallId): bool {
        if (scope_can_firewall($firewallId)) {
            return false;
        }
        if (function_exists('audit_log')) {
            audit_log('authz.scope_denied', [
                'firewall_id' => $firewallId,
                'success'     => false,
                'message'     => 'Firewall outside the user\'s customer scope',
            ]);
        }
        return true;
    }
}

if (!function_exists('scope_set_customers')) {
    /**
     * Replace a user's customer scope. An empty list removes every row, which
     * makes the user unrestricted again. Unknown customer ids are dropped.
     * Admins ignore their rows (scope_customer_ids), so this is meaningful for
     * technicians and read-only users.
     *
     * Before 3.82.0 user_customer_scopes could only be filled by hand in SQL.
     *
     * @param int[] $customerIds
     * @return int[] the customer ids now stored
     * @since 3.82.0
     */
    function scope_set_customers(int $userId, array $customerIds): array {
        $ids = array_values(array_unique(array_filter(array_map('intval', $customerIds), fn($i) => $i > 0)));
        if ($ids) {
            $in = implode(',', array_fill(0, count($ids), '?'));
            $s = db()->prepare("SELECT id FROM customers WHERE id IN ({$in})");
            $s->execute($ids);
            $ids = array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN));
            sort($ids);
        }
        $before = db()->prepare('SELECT customer_id FROM user_customer_scopes WHERE user_id = ? ORDER BY customer_id');
        $before->execute([$userId]);
        $old = array_map('intval', $before->fetchAll(PDO::FETCH_COLUMN));

        $pdo = db();
        $pdo->beginTransaction();
        try {
            $pdo->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$userId]);
            $ins = $pdo->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)');
            foreach ($ids as $cid) {
                $ins->execute([$userId, $cid]);
            }
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        scope_cache_forget();
        if ($old !== $ids && function_exists('audit_log')) {
            audit_log('user.scope', [
                'object_type' => 'user',
                'object_id'   => (string)$userId,
                'message'     => $ids ? 'Customer access limited to ' . count($ids) . ' customer(s)' : 'Customer access unrestricted',
                'metadata'    => ['before' => $old, 'after' => $ids],
            ]);
        }
        return $ids;
    }
}
