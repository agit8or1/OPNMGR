<?php
/**
 * Firewall groups (roadmap fleet.groups).
 *
 * A group is a named, many-to-many set of firewalls used to filter the fleet list and the dashboard and to target a
 * bulk operation. Groups organise; they grant nothing: membership never widens what a user may see or do.
 *
 * Customer scope (inc/scope.php, SECURITY.md "Customer scope"):
 *   - A customer group (customer_id set) holds only that customer's firewalls. A fleet-wide group (customer_id NULL)
 *     may hold any firewalls and is visible only to users without a customer scope.
 *   - A scoped user sees a group only when its customer is in their scope AND every member firewall is in their
 *     scope. A group that is not visible answers exactly like one that does not exist.
 *   - Members are only ever added from firewalls in the acting user's scope, and to a customer group only from that
 *     customer. A set with one bad target is refused as a whole.
 *   - If a member firewall later moves to another customer, the group stops being visible to users who cannot see
 *     that customer (fail closed) until an unrestricted user removes it.
 *
 * Changes need group.manage (inc/permissions.php); pages check it and so does every write here when a user is signed
 * in. CLI and system contexts (no session) are unrestricted, as in inc/scope.php.
 */

require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/audit.php';

if (!defined('FG_NAME_MAX')) {
    define('FG_NAME_MAX', 100);
    define('FG_DESCRIPTION_MAX', 255);
    define('FG_MEMBERS_MAX', 2000);
}

if (!function_exists('fg_visible_sql')) {
    /**
     * WHERE condition on firewall_groups (alias $g) for the groups the current user may see.
     *
     * @return array{0:string, 1:array<int,int>}
     */
    function fg_visible_sql(string $g = 'g'): array {
        $ids = scope_customer_ids();
        if ($ids === null) {
            return ['1=1', []];
        }
        if (!$ids) {
            return ['1=0', []];
        }
        $in = implode(',', array_fill(0, count($ids), '?'));
        $sql = "({$g}.customer_id IN ({$in}) AND NOT EXISTS (SELECT 1 FROM firewall_group_members fgm_v"
             . " JOIN firewalls fgf_v ON fgf_v.id = fgm_v.firewall_id"
             . " WHERE fgm_v.group_id = {$g}.id AND (fgf_v.customer_id IS NULL OR fgf_v.customer_id NOT IN ({$in}))))";
        return [$sql, array_merge($ids, $ids)];
    }
}

if (!function_exists('fg_can_manage')) {
    /** Whether the caller may change groups: group.manage when signed in; CLI/system contexts may. */
    function fg_can_manage(): bool {
        if (!isset($_SESSION['user_id'])) {
            return PHP_SAPI === 'cli';
        }
        return function_exists('can') && can('group.manage');
    }
}

if (!function_exists('fg_list')) {
    /**
     * Groups the current user may see, with customer name and member count.
     *
     * @return array<int, array<string, mixed>>
     */
    function fg_list(): array {
        [$w, $p] = fg_visible_sql('g');
        $s = db()->prepare("SELECT g.id, g.name, g.description, g.customer_id, c.name AS customer_name, g.created_at, g.updated_at,
                                   (SELECT COUNT(*) FROM firewall_group_members m WHERE m.group_id = g.id) AS member_count
                              FROM firewall_groups g LEFT JOIN customers c ON c.id = g.customer_id
                             WHERE {$w}
                             ORDER BY c.name IS NOT NULL, c.name, g.name");
        $s->execute($p);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('fg_get')) {
    /**
     * One group, or null when it does not exist or the current user may not see it (the two are indistinguishable).
     *
     * @return array<string, mixed>|null
     */
    function fg_get(int $id): ?array {
        if ($id <= 0) {
            return null;
        }
        [$w, $p] = fg_visible_sql('g');
        $s = db()->prepare("SELECT g.id, g.name, g.description, g.customer_id, c.name AS customer_name, g.created_at, g.updated_at
                              FROM firewall_groups g LEFT JOIN customers c ON c.id = g.customer_id
                             WHERE g.id = ? AND {$w}");
        $s->execute(array_merge([$id], $p));
        $row = $s->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }
}

if (!function_exists('fg_members')) {
    /**
     * Member firewalls of a visible group (empty for an invisible or missing one). Limited to the user's scope as well,
     * although a visible group has no other members.
     *
     * @return array<int, array<string, mixed>>
     */
    function fg_members(int $groupId): array {
        if (fg_get($groupId) === null) {
            return [];
        }
        [$sw, $sp] = scope_sql('f.customer_id');
        $s = db()->prepare("SELECT f.id, f.hostname, f.status, f.customer_id, c.name AS customer_name, s.name AS site_name
                              FROM firewall_group_members m
                              JOIN firewalls f ON f.id = m.firewall_id
                              LEFT JOIN customers c ON c.id = f.customer_id
                              LEFT JOIN sites s ON s.id = f.site_id
                             WHERE m.group_id = ? AND {$sw}
                             ORDER BY f.hostname");
        $s->execute(array_merge([$groupId], $sp));
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('fg_member_ids')) {
    /**
     * Member firewall ids of a visible group, for filters and bulk targets.
     *
     * @return int[]
     */
    function fg_member_ids(int $groupId): array {
        return array_map(fn($r) => (int)$r['id'], fg_members($groupId));
    }
}

if (!function_exists('fg_firewall_filter_sql')) {
    /**
     * Condition restricting firewalls (alias $f) to the members of a group, for list queries. An invisible or missing
     * group matches nothing, so the two look the same.
     *
     * @return array{0:string, 1:array<int,int>}
     */
    function fg_firewall_filter_sql(int $groupId, string $f = 'f'): array {
        if (fg_get($groupId) === null) {
            return ['1=0', []];
        }
        return ["EXISTS (SELECT 1 FROM firewall_group_members fgm_f WHERE fgm_f.group_id = ? AND fgm_f.firewall_id = {$f}.id)", [$groupId]];
    }
}

if (!function_exists('fg_groups_for_firewalls')) {
    /**
     * Visible group ids per firewall, for the given firewall ids.
     *
     * @param int[] $firewallIds
     * @return array<int, int[]> firewall id => group ids
     */
    function fg_groups_for_firewalls(array $firewallIds): array {
        $firewallIds = array_values(array_unique(array_filter(array_map('intval', $firewallIds), fn($i) => $i > 0)));
        if (!$firewallIds) {
            return [];
        }
        [$w, $p] = fg_visible_sql('g');
        $in = implode(',', array_fill(0, count($firewallIds), '?'));
        $s = db()->prepare("SELECT m.firewall_id, m.group_id FROM firewall_group_members m JOIN firewall_groups g ON g.id = m.group_id
                             WHERE m.firewall_id IN ({$in}) AND {$w}");
        $s->execute(array_merge($firewallIds, $p));
        $out = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $out[(int)$r['firewall_id']][] = (int)$r['group_id'];
        }
        return $out;
    }
}

if (!function_exists('fg_save')) {
    /**
     * Create ($id null) or rename/redescribe/re-home a group.
     *
     * @param array<string, mixed> $in name, description, customer_id (0 or empty = fleet-wide)
     * @return array{ok:bool, error:string, id:int}
     */
    function fg_save(array $in, ?int $id = null): array {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'id' => 0];
        if (!fg_can_manage()) {
            return $fail('Your role does not permit changing groups.');
        }
        $name = trim((string)($in['name'] ?? ''));
        $desc = trim((string)($in['description'] ?? ''));
        $rawCustomer = $in['customer_id'] ?? '';
        if ($rawCustomer !== '' && $rawCustomer !== null && !preg_match('/^\d+$/', (string)$rawCustomer)) {
            return $fail('Customer not found.');
        }
        $customer = (int)$rawCustomer > 0 ? (int)$rawCustomer : null;

        if ($name === '') {
            return $fail('A group needs a name.');
        }
        if (mb_strlen($name) > FG_NAME_MAX) {
            return $fail('The name is limited to ' . FG_NAME_MAX . ' characters.');
        }
        if (mb_strlen($desc) > FG_DESCRIPTION_MAX) {
            return $fail('The description is limited to ' . FG_DESCRIPTION_MAX . ' characters.');
        }
        if (preg_match('/[\x00-\x1F\x7F]/u', $name . $desc) || !mb_check_encoding($name . $desc, 'UTF-8')) {
            return $fail('The name and description may not contain control characters.');
        }

        // Fleet-wide groups are for unrestricted users; a customer group needs that customer in scope and must exist.
        if ($customer === null) {
            if (scope_customer_ids() !== null) {
                return $fail('Choose one of your customers for this group.');
            }
        } else {
            $c = db()->prepare('SELECT COUNT(*) FROM customers WHERE id = ?');
            $c->execute([$customer]);
            if (!(int)$c->fetchColumn() || !scope_can_customer($customer)) {
                return $fail('Customer not found.');
            }
        }

        $before = null;
        if ($id !== null) {
            $before = fg_get($id);
            if ($before === null) {
                return $fail('Group not found.');
            }
            // Re-homing to a customer: every current member must already belong to it.
            if ($customer !== null && $customer !== ($before['customer_id'] === null ? null : (int)$before['customer_id'])) {
                $m = db()->prepare('SELECT COUNT(*) FROM firewall_group_members m JOIN firewalls f ON f.id = m.firewall_id
                                     WHERE m.group_id = ? AND (f.customer_id IS NULL OR f.customer_id <> ?)');
                $m->execute([$id, $customer]);
                if ((int)$m->fetchColumn() > 0) {
                    return $fail('Every member must belong to the chosen customer; remove the others first.');
                }
            }
        }

        $dup = db()->prepare('SELECT COUNT(*) FROM firewall_groups WHERE name = ? AND customer_id <=> ? AND id <> ?');
        $dup->execute([$name, $customer, $id ?? 0]);
        if ((int)$dup->fetchColumn() > 0) {
            return $fail('A group with this name already exists for this customer.');
        }

        try {
            if ($id === null) {
                db()->prepare('INSERT INTO firewall_groups (name, description, customer_id, created_by) VALUES (?, ?, ?, ?)')
                    ->execute([$name, $desc, $customer, isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null]);
                $id = (int)db()->lastInsertId();
            } else {
                db()->prepare('UPDATE firewall_groups SET name = ?, description = ?, customer_id = ? WHERE id = ?')
                    ->execute([$name, $desc, $customer, $id]);
            }
        } catch (PDOException $e) {
            if ($e->getCode() === '23000') {
                return $fail('A group with this name already exists for this customer.');
            }
            throw $e;
        }
        audit_log($before === null ? 'firewall_group.create' : 'firewall_group.update', [
            'object_type' => 'firewall_group',
            'object_id'   => (string)$id,
            'customer_id' => $customer,
            'message'     => ($before === null ? 'Firewall group created: ' : 'Firewall group updated: ') . $name,
            'metadata'    => $before === null ? ['customer_id' => $customer]
                : ['before' => ['name' => $before['name'], 'customer_id' => $before['customer_id']], 'after' => ['name' => $name, 'customer_id' => $customer]],
        ]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }
}

if (!function_exists('fg_delete')) {
    /**
     * Delete a visible group and its memberships. The firewalls themselves are never touched.
     *
     * @return array{ok:bool, error:string}
     */
    function fg_delete(int $id): array {
        if (!fg_can_manage()) {
            return ['ok' => false, 'error' => 'Your role does not permit changing groups.'];
        }
        $g = fg_get($id);
        if ($g === null) {
            return ['ok' => false, 'error' => 'Group not found.'];
        }
        db()->prepare('DELETE FROM firewall_groups WHERE id = ?')->execute([$id]);
        audit_log('firewall_group.delete', [
            'object_type' => 'firewall_group',
            'object_id'   => (string)$id,
            'customer_id' => $g['customer_id'] === null ? null : (int)$g['customer_id'],
            'message'     => 'Firewall group deleted: ' . $g['name'],
        ]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('fg_eligible_firewalls')) {
    /**
     * Firewalls the current user may put in this group: in their scope and, for a customer group, of that customer.
     *
     * @param array<string, mixed> $group a row from fg_get()
     * @param int[]|null $onlyIds limit the answer to these firewall ids
     * @return array<int, array<string, mixed>>
     */
    function fg_eligible_firewalls(array $group, ?array $onlyIds = null): array {
        [$sw, $sp] = scope_sql('f.customer_id');
        $sql = "SELECT f.id, f.hostname, f.status, f.customer_id, c.name AS customer_name, s.name AS site_name
                  FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id LEFT JOIN sites s ON s.id = f.site_id
                 WHERE {$sw}";
        if ($group['customer_id'] !== null) {
            $sql .= ' AND f.customer_id = ?';
            $sp[] = (int)$group['customer_id'];
        }
        if ($onlyIds !== null) {
            $onlyIds = array_values(array_map('intval', $onlyIds));
            if (!$onlyIds) {
                return [];
            }
            $sql .= ' AND f.id IN (' . implode(',', array_fill(0, count($onlyIds), '?')) . ')';
            $sp = array_merge($sp, $onlyIds);
        }
        $s = db()->prepare($sql . ' ORDER BY f.hostname LIMIT ' . (int)FG_MEMBERS_MAX);
        $s->execute($sp);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('fg_set_members')) {
    /**
     * Replace a visible group's members. Every id must name a firewall the user may put in the group (in scope, and of
     * the group's customer); otherwise nothing changes and the answer is "not found", whether the firewall is missing
     * or out of scope.
     *
     * @param int[] $firewallIds
     * @return array{ok:bool, error:string, added:int, removed:int}
     */
    function fg_set_members(int $groupId, array $firewallIds): array {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'added' => 0, 'removed' => 0];
        if (!fg_can_manage()) {
            return $fail('Your role does not permit changing groups.');
        }
        $g = fg_get($groupId);
        if ($g === null) {
            return $fail('Group not found.');
        }
        $ids = [];
        foreach ($firewallIds as $raw) {
            if (!is_scalar($raw) || !preg_match('/^\d+$/', (string)$raw) || (int)$raw <= 0) {
                return $fail('Firewall not found.');
            }
            $ids[(int)$raw] = true;
        }
        $ids = array_keys($ids);
        if (count($ids) > FG_MEMBERS_MAX) {
            return $fail('A group is limited to ' . FG_MEMBERS_MAX . ' firewalls.');
        }
        if ($ids) {
            $eligible = array_flip(array_map(fn($r) => (int)$r['id'], fg_eligible_firewalls($g, $ids)));
            foreach ($ids as $fid) {
                if (!isset($eligible[$fid])) {
                    if (function_exists('audit_log') && !scope_can_firewall($fid)) {
                        audit_log('authz.scope_denied', ['firewall_id' => $fid, 'success' => false,
                            'message' => 'Firewall outside the user\'s customer scope (group membership)']);
                    }
                    return $fail('Firewall not found.');
                }
            }
        }

        $cur = db()->prepare('SELECT firewall_id FROM firewall_group_members WHERE group_id = ?');
        $cur->execute([$groupId]);
        $old = array_map('intval', $cur->fetchAll(PDO::FETCH_COLUMN));
        $add = array_values(array_diff($ids, $old));
        $del = array_values(array_diff($old, $ids));

        $pdo = db();
        $pdo->beginTransaction();
        try {
            $d = $pdo->prepare('DELETE FROM firewall_group_members WHERE group_id = ? AND firewall_id = ?');
            foreach ($del as $fid) {
                $d->execute([$groupId, $fid]);
            }
            $i = $pdo->prepare('INSERT INTO firewall_group_members (group_id, firewall_id, added_by) VALUES (?, ?, ?)');
            foreach ($add as $fid) {
                $i->execute([$groupId, $fid, isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null]);
            }
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        if ($add || $del) {
            audit_log('firewall_group.members', [
                'object_type' => 'firewall_group',
                'object_id'   => (string)$groupId,
                'customer_id' => $g['customer_id'] === null ? null : (int)$g['customer_id'],
                'message'     => sprintf('Firewall group %s: %d added, %d removed', $g['name'], count($add), count($del)),
                'metadata'    => ['added' => $add, 'removed' => $del],
            ]);
        }
        return ['ok' => true, 'error' => '', 'added' => count($add), 'removed' => count($del)];
    }
}
