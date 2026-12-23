<?php
/**
 * Emergency blocking (3.98.0). Block an IP address or network on one firewall, a customer, several customers or the
 * user's whole fleet, for a set time or (administrators) permanently, with a reason and an optional ticket.
 *
 * How it is enforced:
 *   - each firewall needs the table OPNMGR_EMERGENCY (an OPNsense "external" alias) and its block rules, deployed
 *     once by a security profile with "Emergency blocking ready" (inc/security/protections.php);
 *   - a block queues the agent action emergency_block on every ready firewall in scope. The script adds the entry to
 *     the table, records it in /var/db/opnmgr/emergency.list, starts a detached timer that removes it at expiry, and
 *     installs a boot hook that restores unexpired entries (and their timers) after a reboot. Expiry therefore happens
 *     on the firewall even while OPNManager is unreachable;
 *   - the script ends by testing the table (pfctl -T test) and prints OPNMGR_EMERGENCY=ok | failed | not_ready. A
 *     firewall counts as enforcing only after that report (emergency_reconcile());
 *   - undo queues emergency_unblock everywhere the block was sent; the block stays 'removing' until every firewall
 *     confirms (OPNMGR_EMERGENCY_REMOVE=ok), failed removals are retried with backoff and raise an incident when the
 *     retries run out (see "removal" below);
 *   - reads are scoped: a restricted user sees a block only through its targets in their customer scope (see
 *     "who may act, and what they may see" below).
 *
 * Refused before anything is queued: special-use, private and over-broad ranges, the manager's addresses and the
 * firewalls' own addresses. Entries on the manual allow list are reported as conflicts.
 */

require_once __DIR__ . '/net.php';
require_once __DIR__ . '/reputation.php';
require_once __DIR__ . '/feeds.php';

if (!defined('EMERGENCY_PFSENSE_MIN_AGENT')) {
    define('EMERGENCY_PFSENSE_MIN_AGENT', '1.0.7');
}

if (!function_exists('emergency_pfsense_agent_ok')) {
    /** pfSense agent 1.0.7 re-applies the emergency list after filter reloads and reboots (3.146.0). */
    function emergency_pfsense_agent_ok(string $version): bool
    {
        $v = preg_replace('/[^0-9.]/', '', $version);
        return $v !== '' && version_compare($v, EMERGENCY_PFSENSE_MIN_AGENT, '>=');
    }

    /**
     * Whether the emergency table and its block rules are in a configuration: [alias count, enabled block rules using it].
     * OPNsense: an external alias and MVC rules. pfSense (3.146.0): a host alias and filter/rule with the alias as
     * source or destination address.
     * @return array{0:int, 1:int}
     */
    function emergency_table_deployed(DOMXPath $x, string $family): array
    {
        $rules = 0;
        if ($family === 'pfsense') {
            $alias = $x->query("/pfsense/aliases/alias[name='OPNMGR_EMERGENCY']")->length;
            foreach ($x->query('/pfsense/filter/rule') as $r) {
                $src = $x->query('source/address', $r)->item(0)?->textContent;
                $dst = $x->query('destination/address', $r)->item(0)?->textContent;
                if ($x->query('type', $r)->item(0)?->textContent === 'block' && $x->query('disabled', $r)->length === 0
                    && ($src === 'OPNMGR_EMERGENCY' || $dst === 'OPNMGR_EMERGENCY')) {
                    $rules++;
                }
            }
            return [$alias, $rules];
        }
        $alias = $x->query("//OPNsense/Firewall/Alias/aliases/alias[name='OPNMGR_EMERGENCY' and type='external']")->length;
        foreach ($x->query('//OPNsense/Firewall/Filter/rules/rule') as $r) {
            $src = $x->query('source_net', $r)->item(0)?->textContent;
            $dst = $x->query('destination_net', $r)->item(0)?->textContent;
            if ($x->query('action', $r)->item(0)?->textContent === 'block' && $x->query('enabled', $r)->item(0)?->textContent === '1'
                && ($src === 'OPNMGR_EMERGENCY' || $dst === 'OPNMGR_EMERGENCY')) {
                $rules++;
            }
        }
        return [$alias, $rules];
    }
}

if (!function_exists('emergency_durations')) {
    /** Duration choices: key => seconds (null = permanent). */
    function emergency_durations(): array
    {
        return ['15m' => 900, '1h' => 3600, '4h' => 14400, '24h' => 86400, '7d' => 604800, 'permanent' => null];
    }

    /** Firewalls a scope covers, limited to the user's customer scope. */
    function emergency_scope_firewalls(string $scopeType, array $ids): array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
        $sql = "SELECT f.id, f.hostname, f.customer_id, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id WHERE {$w}";
        if ($scopeType === 'firewall' || $scopeType === 'customer' || $scopeType === 'customers') {
            if (!$ids) { return []; }
            $col = $scopeType === 'firewall' ? 'f.id' : 'f.customer_id';
            $sql .= " AND {$col} IN (" . implode(',', array_fill(0, count($ids), '?')) . ')';
            $p = array_merge($p, $ids);
        } elseif ($scopeType !== 'fleet') {
            return [];
        }
        $q = db()->prepare($sql . ' ORDER BY c.name, f.hostname');
        $q->execute($p);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /** Is the emergency table deployed on this firewall (per its newest configuration backup)? */
    function emergency_firewall_ready(int $firewallId): array
    {
        $fw = platform_firewall($firewallId);
        $family = $fw ? platform_adapter($fw)->family() : '';
        if (!in_array($family, ['opnsense', 'pfsense'], true)) {
            return ['ready' => false, 'reason' => 'Emergency blocking needs a verified OPNsense or pfSense firewall'];
        }
        // 3.146.0: pfSense empties the table on every filter reload; agent 1.0.7 puts unexpired entries back each check-in.
        if ($family === 'pfsense' && !emergency_pfsense_agent_ok((string)($fw['agent_version'] ?? ''))) {
            return ['ready' => false, 'reason' => 'Emergency blocking needs pfSense agent ' . EMERGENCY_PFSENSE_MIN_AGENT . ' or later on this firewall'];
        }
        $base = policy_base_config($firewallId);
        if (!$base['ok']) {
            return ['ready' => false, 'reason' => 'No usable configuration backup to check'];
        }
        $doc = policy_dom_load($base['xml']);
        $x = $doc ? new DOMXPath($doc) : null;
        [$alias, $rules] = $x ? emergency_table_deployed($x, $family) : [0, 0];
        if (!$alias || !$rules) {
            return ['ready' => false, 'reason' => 'The emergency table is not deployed: assign a security profile with "Emergency blocking ready" (Standard or stronger) and deploy it'];
        }
        $cap = platform_capability_allows($fw, 'firewall.emergency_block');
        if (!$cap['allowed']) {
            return ['ready' => false, 'reason' => $cap['reason']];
        }
        return ['ready' => true, 'reason' => ''];
    }

    /**
     * Check a request without changing anything: the value, the firewalls it would reach, which are ready, and
     * conflicts. @return array{ok:bool, errors:string[], value:string, firewalls:array, conflicts:string[], expires_at:?string, duration:?int}
     */
    function emergency_preview(array $in): array
    {
        $errors = [];
        $conflicts = [];
        $n = security_net_normalize((string)($in['value'] ?? ''));
        if (!$n['ok']) {
            $errors[] = "'" . mb_substr((string)($in['value'] ?? ''), 0, 64) . "' cannot be blocked: {$n['reason']}";
        }
        $durKey = (string)($in['duration'] ?? '1h');
        $durations = emergency_durations();
        if ($durKey === 'custom') {
            $mins = (int)($in['custom_minutes'] ?? 0);
            $duration = $mins >= 5 && $mins <= 43200 ? $mins * 60 : -1;
            if ($duration < 0) { $errors[] = 'A custom duration is 5 minutes to 30 days'; }
        } elseif (array_key_exists($durKey, $durations)) {
            $duration = $durations[$durKey];
        } else {
            $duration = -1;
            $errors[] = 'Choose a duration';
        }
        if ($duration === null && !(function_exists('can') && can('security.emergency_permanent'))) {
            $errors[] = 'A permanent block needs an administrator';
        }
        if (mb_strlen(trim((string)($in['reason'] ?? ''))) < 5) {
            $errors[] = 'Give a reason (at least 5 characters)';
        }
        $scope = (string)($in['scope_type'] ?? '');
        $ids = (array)($in['scope_ids'] ?? []);
        $fws = in_array($scope, ['firewall', 'customer', 'customers', 'fleet'], true) ? emergency_scope_firewalls($scope, $ids) : [];
        if (!$fws) {
            $errors[] = 'Choose where to block: no firewall in your scope matches';
        }
        $value = $n['ok'] ? $n['value'] : '';
        foreach ($fws as &$f) {
            $f += emergency_firewall_ready((int)$f['id']);
            if ($value !== '') {
                foreach (security_rep_protected_addresses((int)$f['id']) as $prot) {
                    if (security_net_contains($value, $prot) || security_net_contains($prot, $value)) {
                        $errors[] = "{$value} covers {$prot}, an address OPNManager uses to reach {$f['hostname']} (the manager or the firewall itself); blocking it would cut management off";
                    }
                }
            }
        }
        unset($f);
        if ($value !== '') {
            foreach (security_manual_active('allow') as $a) {
                if (security_net_contains((string)$a['value'], $value) || security_net_contains($value, (string)$a['value'])) {
                    $conflicts[] = "{$a['value']} is on the manual allow list" . ($a['customer_name'] ? " for {$a['customer_name']}" : '') . ": {$a['reason']}. The emergency block applies anyway.";
                }
            }
            // Only blocks the user can see count: an active block elsewhere is none of their business.
            if (emergency_block_visible_ids(['active'], null, 1, true, $value)) {
                $conflicts[] = "{$value} already has an active emergency block; this adds another with its own expiry.";
            }
        }
        $ready = array_filter($fws, fn($f) => $f['ready']);
        if ($fws && !$ready) {
            $errors[] = 'None of these firewalls is ready for emergency blocks (see each firewall below)';
        }
        return ['ok' => !$errors, 'errors' => array_values(array_unique($errors)), 'value' => $value, 'firewalls' => $fws, 'conflicts' => $conflicts,
                'duration' => $duration === -1 ? null : $duration, 'permanent' => $duration === null,
                'expires_at' => is_int($duration) && $duration > 0 ? date('Y-m-d H:i:s', time() + $duration) : null];
    }

    /** First address of a canonical CIDR, for pfctl -T test. */
    function emergency_test_address(string $cidr): string
    {
        return explode('/', $cidr, 2)[0];
    }

    /** The boot hook that restores unexpired entries after a reboot (static text; values come from the list file). */
    function emergency_boot_hook(): string
    {
        return <<<'HOOK'
#!/bin/sh
# OPNManager: restore emergency blocks after a reboot. Each entry removes itself at its expiry.
T=OPNMGR_EMERGENCY
F=/var/db/opnmgr/emergency.list
[ -f "$F" ] || exit 0
NOW=$(date +%s)
while read -r V EXP IDF; do
    case "$V" in ''|*[!0-9a-fA-F.:/]*) continue ;; esac
    case "$EXP" in ''|*[!0-9]*) continue ;; esac
    if [ "$EXP" -ne 0 ] && [ "$EXP" -le "$NOW" ]; then continue; fi
    /sbin/pfctl -t "$T" -T add "$V" >/dev/null 2>&1
    if [ "$EXP" -ne 0 ]; then
        /usr/sbin/daemon -f /bin/sh /usr/local/opnmgr/emergency_expire.sh "$V" "$IDF" $((EXP - NOW))
    fi
done < "$F"
awk -v now="$NOW" '$2 == 0 || $2 > now' "$F" > "$F.tmp" && mv "$F.tmp" "$F"
HOOK;
    }

    /** Removes one entry when its timer ends, unless it was undone or another block still holds the same value. */
    function emergency_expire_helper(): string
    {
        return <<<'EXPIRE'
#!/bin/sh
# OPNManager: emergency block expiry. Usage: emergency_expire.sh VALUE id=N SECONDS
V="$1"; IDF="$2"; S="$3"
T=OPNMGR_EMERGENCY
F=/var/db/opnmgr/emergency.list
case "$V" in ''|*[!0-9a-fA-F.:/]*) exit 1 ;; esac
case "$S" in *[!0-9]*) exit 1 ;; esac
sleep "$S"
grep -q " $IDF\$" "$F" 2>/dev/null || exit 0
grep -v " $IDF\$" "$F" > "$F.tmp"; mv "$F.tmp" "$F"
awk -v v="$V" '$1 == v { found = 1 } END { exit found ? 0 : 1 }' "$F" || /sbin/pfctl -t "$T" -T delete "$V" >/dev/null 2>&1
exit 0
EXPIRE;
    }

    /** The emergency_block script for one firewall. All values are validated before they reach here. */
    function emergency_block_script(int $blockId, string $value, int $expiresEpoch, string $family = 'opnsense'): string
    {
        if (!preg_match('#^[0-9a-fA-F.:]+/\d{1,3}$#', $value)) {
            throw new InvalidArgumentException('emergency value is not canonical');
        }
        $test = emergency_test_address($value);
        $helper = emergency_expire_helper();
        // OPNsense restores entries at boot from a syshook. pfSense has no syshook directory, and it empties the table on
        // every filter reload as well: its agent (1.0.7) re-applies emergency.list and drops expired entries each check-in.
        $restore = $family === 'pfsense'
            ? '# pfSense: the agent re-applies this list after filter reloads and reboots (pfSense agent 1.0.7).'
            : "cat > /usr/local/etc/rc.syshook.d/start/61-opnmgr-emergency <<'OPNMGR_HOOK'\n" . emergency_boot_hook()
              . "\nOPNMGR_HOOK\nchmod 700 /usr/local/etc/rc.syshook.d/start/61-opnmgr-emergency";
        return <<<SCRIPT
#!/bin/sh
# OPNManager emergency block #{$blockId}
T=OPNMGR_EMERGENCY
V='{$value}'
EXP={$expiresEpoch}
IDF='id={$blockId}'
D=/var/db/opnmgr
F="\$D/emergency.list"
umask 077
mkdir -p "\$D" /usr/local/opnmgr
if ! /sbin/pfctl -t "\$T" -T show >/dev/null 2>&1; then
    echo "OPNMGR_EMERGENCY=not_ready the table \$T is not loaded on this firewall"
    exit 0
fi
NOW=\$(date +%s)
if [ "\$EXP" -ne 0 ] && [ "\$EXP" -le "\$NOW" ]; then echo "OPNMGR_EMERGENCY=expired"; exit 0; fi
cat > /usr/local/opnmgr/emergency_expire.sh <<'OPNMGR_EXPIRE'
{$helper}
OPNMGR_EXPIRE
chmod 700 /usr/local/opnmgr/emergency_expire.sh
{$restore}
{ grep -v " \$IDF\\\$" "\$F" 2>/dev/null; echo "\$V \$EXP \$IDF"; } > "\$F.tmp" && mv "\$F.tmp" "\$F"
/sbin/pfctl -t "\$T" -T add "\$V" >/dev/null 2>&1
if [ "\$EXP" -ne 0 ]; then
    /usr/sbin/daemon -f /bin/sh /usr/local/opnmgr/emergency_expire.sh "\$V" "\$IDF" \$((EXP - NOW))
fi
if /sbin/pfctl -t "\$T" -T test '{$test}' >/dev/null 2>&1; then
    echo "OPNMGR_EMERGENCY=ok"
else
    echo "OPNMGR_EMERGENCY=failed the table does not contain the entry after adding it"
fi
SCRIPT;
    }

    /** The emergency_unblock script: removes this block; the value leaves the table only if no other block holds it. */
    function emergency_unblock_script(int $blockId, string $value): string
    {
        if (!preg_match('#^[0-9a-fA-F.:]+/\d{1,3}$#', $value)) {
            throw new InvalidArgumentException('emergency value is not canonical');
        }
        $test = emergency_test_address($value);
        return <<<SCRIPT
#!/bin/sh
# OPNManager emergency unblock #{$blockId}
T=OPNMGR_EMERGENCY
V='{$value}'
IDF='id={$blockId}'
F=/var/db/opnmgr/emergency.list
umask 077
if [ -f "\$F" ]; then grep -v " \$IDF\\\$" "\$F" > "\$F.tmp"; mv "\$F.tmp" "\$F"; fi
if [ -f "\$F" ] && awk -v v="\$V" '\$1 == v { found = 1 } END { exit found ? 0 : 1 }' "\$F"; then
    echo "OPNMGR_EMERGENCY_REMOVE=ok (another emergency block still holds this address)"
    exit 0
fi
/sbin/pfctl -t "\$T" -T delete "\$V" >/dev/null 2>&1
if /sbin/pfctl -t "\$T" -T test '{$test}' >/dev/null 2>&1; then
    echo "OPNMGR_EMERGENCY_REMOVE=failed the table still contains the entry"
else
    echo "OPNMGR_EMERGENCY_REMOVE=ok"
fi
SCRIPT;
    }


    // --- who may act, and what they may see --------------------------------------------------------------------------
    //
    // Visibility (3.118.x): a restricted user (inc/scope.php) sees a block only through its targets on firewalls in
    // their customer scope, and only those targets. Targets elsewhere are never returned: not their hostnames, states,
    // details, ids or how many there are. The block's own fields (address, reason, ticket, who created it, expiry) stay
    // visible to anyone who shares at least one of its firewalls, because that user's firewalls are affected by it and
    // they need to know why and by whom. The one thing they learn about the rest is a boolean, can_manage = false,
    // which is what hides Undo and Retry (a block is undone everywhere or nowhere). scope_ids (the customers or
    // firewalls chosen at creation) is withheld from such a user because it may name other customers.

    /** Undo, retry and create need security.emergency_block, checked here as well as on the page. */
    function emergency_can_act(): bool
    {
        return function_exists('can') && can('security.emergency_block');
    }

    /** Most removal attempts per firewall before the automatic retries stop and an incident is raised. */
    function emergency_remove_max_attempts(): int
    {
        return 5;
    }

    /** Seconds before automatic retry N+1 after N failed attempts: 1, 2, 4, 8 ... minutes, at most an hour. */
    function emergency_retry_delay(int $attempts): int
    {
        return (int)min(3600, 60 * (2 ** max(0, $attempts - 1)));
    }

    /**
     * Every target of a block, unscoped. Internal: for reconciliation and for the all-in-scope check before a change;
     * never render its result.
     */
    function emergency_block_get_all(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM emergency_blocks WHERE id = ?');
        $q->execute([$id]);
        $b = $q->fetch(PDO::FETCH_ASSOC);
        if (!$b) {
            return null;
        }
        $t = db()->prepare('SELECT t.*, f.hostname, f.customer_id FROM emergency_block_targets t JOIN firewalls f ON f.id = t.firewall_id WHERE t.block_id = ? ORDER BY f.hostname');
        $t->execute([$id]);
        $b['targets'] = $t->fetchAll(PDO::FETCH_ASSOC);
        return $b;
    }

    /**
     * One block as the current user may see it: only targets on firewalls in their scope, or null when there are none.
     * can_manage says whether every target is in scope (undo and retry need that).
     */
    function emergency_block_get(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM emergency_blocks WHERE id = ?');
        $q->execute([$id]);
        $b = $q->fetch(PDO::FETCH_ASSOC);
        if (!$b) {
            return null;
        }
        [$w, $p] = scope_sql('f.customer_id');
        $t = db()->prepare("SELECT t.*, f.hostname FROM emergency_block_targets t JOIN firewalls f ON f.id = t.firewall_id
                             WHERE t.block_id = ? AND {$w} ORDER BY f.hostname");
        $t->execute(array_merge([$id], $p));
        $b['targets'] = $t->fetchAll(PDO::FETCH_ASSOC);
        if (!$b['targets']) {
            return null;
        }
        $b['can_manage'] = true;
        if (scope_customer_ids() !== null) {
            $all = db()->prepare('SELECT COUNT(*) FROM emergency_block_targets WHERE block_id = ?');
            $all->execute([$id]);
            $b['can_manage'] = (int)$all->fetchColumn() === count($b['targets']);
        }
        if (!$b['can_manage']) {
            $b['scope_ids'] = null;
        }
        return $b;
    }

    /**
     * Ids of the blocks the user can see (a target on a firewall in scope), newest first.
     * @param string[]|null $statuses block statuses to include (null = all)
     * @param int[]|null $firewallIds further limit to blocks with a target on one of these firewalls (dashboard view)
     */
    function emergency_block_visible_ids(?array $statuses = null, ?array $firewallIds = null, int $limit = 100, bool $unexpiredOnly = false, ?string $value = null): array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $sql = "SELECT DISTINCT b.id FROM emergency_blocks b JOIN emergency_block_targets t ON t.block_id = b.id JOIN firewalls f ON f.id = t.firewall_id WHERE {$w}";
        if ($statuses !== null) {
            if (!$statuses) { return []; }
            $sql .= ' AND b.status IN (' . implode(',', array_fill(0, count($statuses), '?')) . ')';
            $p = array_merge($p, array_values($statuses));
        }
        if ($firewallIds !== null) {
            $firewallIds = array_values(array_unique(array_map('intval', $firewallIds)));
            if (!$firewallIds) { return []; }
            $sql .= ' AND t.firewall_id IN (' . implode(',', array_fill(0, count($firewallIds), '?')) . ')';
            $p = array_merge($p, $firewallIds);
        }
        if ($unexpiredOnly) {
            $sql .= ' AND (b.expires_at IS NULL OR b.expires_at > NOW())';
        }
        if ($value !== null) {
            $sql .= ' AND b.value = ?';
            $p[] = $value;
        }
        $q = db()->prepare($sql . ' ORDER BY b.id DESC LIMIT ' . max(1, min(500, $limit)));
        $q->execute($p);
        return array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
    }

    /** Blocks the user can see, newest first, each with its in-scope targets only. */
    function emergency_block_list(bool $activeOnly = true, int $limit = 100, ?array $firewallIds = null): array
    {
        $out = [];
        foreach (emergency_block_visible_ids($activeOnly ? ['active'] : null, $firewallIds, $limit) as $id) {
            if ($b = emergency_block_get($id)) { $out[] = $b; }
        }
        return $out;
    }

    /** Active, unexpired blocks the user can see (Security Center count), optionally limited to some firewalls. */
    function emergency_active_count(?array $firewallIds = null): int
    {
        return count(emergency_block_visible_ids(['active'], $firewallIds, 500, true));
    }

    // --- audit ----------------------------------------------------------------------------------------------------------

    /**
     * Per-firewall audit row: firewall_id and customer_id are set, so the audit view shows it only to users whose
     * scope covers that firewall. Messages carry the block id, address and this firewall only.
     */
    function emergency_audit_target(string $action, array $b, array $t, string $message, array $extra = []): void
    {
        $cid = $t['customer_id'] ?? null;
        if (!array_key_exists('customer_id', $t)) {
            $s = db()->prepare('SELECT customer_id FROM firewalls WHERE id = ?');
            $s->execute([(int)$t['firewall_id']]);
            $cid = $s->fetchColumn() ?: null;
        }
        audit_log($action, $extra + ['object_type' => 'emergency_block', 'object_id' => (string)$b['id'],
            'firewall_id' => (int)$t['firewall_id'], 'customer_id' => $cid !== null ? (int)$cid : null,
            'message' => mb_substr("Emergency block #{$b['id']} ({$b['value']}): {$message}", 0, 500),
            'metadata' => ['block_id' => (int)$b['id'], 'firewall_id' => (int)$t['firewall_id'], 'value' => $b['value']] + ($extra['metadata'] ?? [])]);
    }

    // --- create ---------------------------------------------------------------------------------------------------------

    /** Create the block and queue it on every ready firewall. Nothing is reported as enforced until a firewall confirms. */
    function emergency_block_create(array $in): array
    {
        if (!emergency_can_act()) {
            return ['ok' => false, 'errors' => ['Your role does not permit emergency blocks'], 'id' => 0];
        }
        $pv = emergency_preview($in);
        if (!$pv['ok']) {
            return ['ok' => false, 'errors' => $pv['errors'], 'id' => 0];
        }
        // emergency_scope_firewalls() already limited this to the user's scope; check again so a change there cannot
        // silently widen what a restricted user reaches.
        foreach ($pv['firewalls'] as $f) {
            if (!scope_can_firewall((int)$f['id'])) {
                return ['ok' => false, 'errors' => ['A firewall in this request is outside your scope'], 'id' => 0];
            }
        }
        $actor = function_exists('policy_actor') ? policy_actor() : (string)($_SESSION['username'] ?? 'system');
        db()->prepare('INSERT INTO emergency_blocks (value, scope_type, scope_ids, reason, ticket, duration_seconds, expires_at, created_by) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$pv['value'], (string)$in['scope_type'], json_encode(array_values(array_map('intval', (array)($in['scope_ids'] ?? [])))),
                       mb_substr(trim((string)$in['reason']), 0, 500), mb_substr(trim((string)($in['ticket'] ?? '')), 0, 128) ?: null,
                       $pv['duration'], $pv['expires_at'], $actor]);
        $id = (int)db()->lastInsertId();
        $b = ['id' => $id, 'value' => $pv['value']];
        $epoch = $pv['expires_at'] ? strtotime($pv['expires_at']) : 0;
        $queued = 0;
        foreach ($pv['firewalls'] as $f) {
            $status = 'not_ready';
            $cmdId = null;
            $detail = $f['reason'];
            if ($f['ready']) {
                $q = queue_firewall_command((int)$f['id'], emergency_block_script($id, $pv['value'], $epoch, (string)(platform_firewall((int)$f['id'])['platform_family'] ?? 'opnsense')),
                    sprintf('Emergency block %s (#%d)', $pv['value'], $id),
                    ['is_raw' => false, 'action' => 'emergency_block', 'risk' => 'HIGH', 'parameters' => ['block_id' => $id, 'value' => $pv['value']]]);
                if ($q['ok']) {
                    [$status, $cmdId, $detail] = ['queued', $q['command_id'], 'Sent; waiting for the firewall to confirm'];
                    $queued++;
                } else {
                    [$status, $detail] = ['refused', $q['error']];
                }
            }
            db()->prepare('INSERT INTO emergency_block_targets (block_id, firewall_id, status, command_id, detail) VALUES (?,?,?,?,?)')
                ->execute([$id, (int)$f['id'], $status, $cmdId, mb_substr((string)$detail, 0, 500)]);
            emergency_audit_target('security.emergency.block.target', $b, $f + ['firewall_id' => (int)$f['id']],
                "block {$status} on this firewall by {$actor}", ['success' => $status === 'queued']);
            if (function_exists('agent_wake')) { @agent_wake((int)$f['id']); }
        }
        audit_log('security.emergency.block', ['object_type' => 'emergency_block', 'object_id' => (string)$id,
            'message' => sprintf('Emergency block #%d %s on %d firewall(s) (%s): %s', $id, $pv['value'], $queued,
                                 $pv['expires_at'] ? 'until ' . $pv['expires_at'] : 'permanent', mb_substr(trim((string)$in['reason']), 0, 200)),
            'metadata' => ['block_id' => $id, 'scope_type' => $in['scope_type'], 'ticket' => $in['ticket'] ?? null, 'firewalls' => array_map('intval', array_column($pv['firewalls'], 'id')),
                           'conflicts' => $pv['conflicts']]]);
        return ['ok' => true, 'errors' => [], 'id' => $id, 'queued' => $queued];
    }

    // --- removal ----------------------------------------------------------------------------------------------------------
    //
    // A block being undone is 'removing'. Each firewall it was sent to is asked to remove it and stays 'removing' until it
    // answers OPNMGR_EMERGENCY_REMOVE=ok ('removed'). A failure to queue, a failure report, or a command that ends
    // without the result line makes it 'remove_failed': retried automatically with backoff up to
    // emergency_remove_max_attempts(), then an incident (security.unblock_failed) until it succeeds. The block becomes
    // 'removed' only when every target is 'removed'. Expiry never touches a block that is being removed: the removal
    // script is idempotent, so a retry after the firewall's own timer fired simply confirms.

    /** Send (or resend) the removal to one firewall. $t is a full target row. */
    function emergency_queue_removal(array $b, array $t, string $why): bool
    {
        $attempt = (int)($t['remove_attempts'] ?? 0) + 1;
        $q = queue_firewall_command((int)$t['firewall_id'], emergency_unblock_script((int)$b['id'], (string)$b['value']),
            sprintf('Undo emergency block %s (#%d)', $b['value'], $b['id']),
            ['is_raw' => false, 'action' => 'emergency_unblock', 'risk' => 'MEDIUM', 'parameters' => ['block_id' => (int)$b['id'], 'value' => $b['value'], 'attempt' => $attempt]]);
        if (!$q['ok']) {
            emergency_removal_failed($b, $t, $attempt, 'Removal could not be queued: ' . $q['error']);
            return false;
        }
        db()->prepare("UPDATE emergency_block_targets SET status = 'removing', remove_command_id = ?, remove_attempts = ?, next_retry_at = NULL, detail = ? WHERE id = ?")
            ->execute([$q['command_id'], $attempt, mb_substr("Removal sent ({$why}, attempt {$attempt}); waiting for the firewall to confirm", 0, 500), (int)$t['id']]);
        emergency_audit_target('security.emergency.unblock.sent', $b, $t, "removal sent ({$why}, attempt {$attempt})",
            $why === 'automatic retry' ? ['actor_type' => 'system', 'user_id' => null, 'username' => null] : []);
        if (function_exists('agent_wake')) { @agent_wake((int)$t['firewall_id']); }
        return true;
    }

    /** Record a failed removal attempt; schedule the next one, or give up and raise an incident. */
    function emergency_removal_failed(array $b, array $t, int $attempts, string $error): void
    {
        $max = emergency_remove_max_attempts();
        $exhausted = $attempts >= $max;
        $next = $exhausted ? null : date('Y-m-d H:i:s', time() + emergency_retry_delay($attempts));
        $detail = $exhausted
            ? "Removal failed after {$attempts} attempts; the address may still be blocked here. Retry by hand. Last error: {$error}"
            : "Removal failed (attempt {$attempts} of {$max}); retrying automatically at {$next}. {$error}";
        db()->prepare("UPDATE emergency_block_targets SET status = 'remove_failed', remove_attempts = ?, next_retry_at = ?, last_error = ?, detail = ? WHERE id = ?")
            ->execute([$attempts, $next, mb_substr($error, 0, 500), mb_substr($detail, 0, 500), (int)$t['id']]);
        $sys = PHP_SAPI === 'cli' && !isset($_SESSION['user_id']) ? ['actor_type' => 'system'] : [];
        emergency_audit_target('security.emergency.unblock.failed', $b, $t, "removal attempt {$attempts} failed: {$error}",
            $sys + ['success' => false, 'metadata' => ['attempts' => $attempts, 'next_retry_at' => $next]]);
        if ($exhausted) {
            emergency_audit_target('security.emergency.unblock.gave_up', $b, $t, "automatic removal stopped after {$attempts} attempts; the address may still be blocked",
                ['actor_type' => 'system', 'success' => false, 'metadata' => ['attempts' => $attempts]]);
            emergency_unblock_incident($b, $t, $attempts, $error);
        }
    }

    /** Open (or refresh) the incident for a removal that gave up. Honours the alert policy like every other condition. */
    function emergency_unblock_incident(array $b, array $t, int $attempts, string $error): int
    {
        require_once __DIR__ . '/../alerting.php';
        $key = 'emergency_block:' . (int)$b['id'];
        // inc/alert_policy.php pulls in the web bootstrap (session), so it is loaded here only where that has already
        // happened; cron/emergency_reconcile.php loads it up front, like cron/evaluate_alerts.php.
        if (!function_exists('alert_policy_allows') && defined('OPNMGR_BOOTSTRAPPED')) {
            require_once __DIR__ . '/../alert_policy.php';
        }
        if (function_exists('alert_policy_allows') && !alert_policy_allows('security.unblock_failed', (int)$t['firewall_id'], $key)) {
            emergency_audit_target('security.emergency.unblock.incident_muted', $b, $t, 'no incident raised: security.unblock_failed is muted by alert policy',
                ['actor_type' => 'system', 'success' => false]);
            return 0;
        }
        return alert_raise('security.unblock_failed', [
            'firewall_id' => (int)$t['firewall_id'],
            'object_key'  => $key,
            'title'       => "Emergency block {$b['value']} could not be removed; it may still be blocked",
            'detail'      => mb_substr("Block #{$b['id']}: removal failed {$attempts} times. Last error: {$error}. Retry it under Security Center > Emergency blocking.", 0, 1000),
            'metadata'    => ['block_id' => (int)$b['id'], 'value' => $b['value'], 'attempts' => $attempts],
        ]);
    }

    /** The firewall confirmed the removal. */
    function emergency_removal_confirmed(array $b, array $t, string $detail): void
    {
        db()->prepare("UPDATE emergency_block_targets SET status = 'removed', removed_at = NOW(), next_retry_at = NULL, last_error = NULL, detail = ? WHERE id = ?")
            ->execute([mb_substr($detail, 0, 500), (int)$t['id']]);
        emergency_audit_target('security.emergency.unblock.confirmed', $b, $t, 'the firewall confirmed the removal', ['actor_type' => 'agent', 'user_id' => null, 'username' => null]);
        require_once __DIR__ . '/../alerting.php';
        alert_resolve('security.unblock_failed', (int)$t['firewall_id'], 'emergency_block:' . (int)$b['id'], 'the firewall confirmed the removal');
    }

    /** A 'removing' block whose every target is removed becomes 'removed'. */
    function emergency_finalize_removal(int $id): bool
    {
        $left = db()->prepare("SELECT COUNT(*) FROM emergency_block_targets WHERE block_id = ? AND status <> 'removed'");
        $left->execute([$id]);
        if ((int)$left->fetchColumn() > 0) {
            return false;
        }
        $u = db()->prepare("UPDATE emergency_blocks SET status = 'removed', removed_at = NOW() WHERE id = ? AND status = 'removing'");
        $u->execute([$id]);
        if ($u->rowCount() === 0) {
            return false;
        }
        $fws = db()->prepare('SELECT firewall_id FROM emergency_block_targets WHERE block_id = ?');
        $fws->execute([$id]);
        audit_log('security.emergency.removed', ['actor_type' => 'system', 'object_type' => 'emergency_block', 'object_id' => (string)$id,
            'message' => "Emergency block #{$id} removed: every firewall confirmed or was never sent it",
            'metadata' => ['block_id' => $id, 'firewalls' => array_map('intval', $fws->fetchAll(PDO::FETCH_COLUMN))]]);
        return true;
    }

    /** Undo: ask every firewall the block was sent to to remove it. The block is 'removing' until they all confirm. */
    function emergency_block_remove(int $id): array
    {
        if (!emergency_can_act()) {
            return ['ok' => false, 'error' => 'Your role does not permit emergency blocks'];
        }
        $b = emergency_block_get($id);
        if (!$b || $b['status'] !== 'active') {
            return ['ok' => false, 'error' => 'No active block with that id'];
        }
        $all = emergency_block_get_all($id);
        foreach ($all['targets'] as $t) {
            if (!scope_can_firewall((int)$t['firewall_id'])) {
                audit_log('security.emergency.unblock', ['object_type' => 'emergency_block', 'object_id' => (string)$id, 'success' => false,
                    'message' => "Undo of emergency block #{$id} refused: it covers firewalls outside the user's scope"]);
                return ['ok' => false, 'error' => 'This block also covers firewalls outside your access; ask someone who covers all of them'];
            }
        }
        $actor = function_exists('policy_actor') ? policy_actor() : (string)($_SESSION['username'] ?? 'system');
        $u = db()->prepare("UPDATE emergency_blocks SET status = 'removing', removed_by = ? WHERE id = ? AND status = 'active'");
        $u->execute([$actor, $id]);
        if ($u->rowCount() === 0) {
            return ['ok' => false, 'error' => 'No active block with that id'];
        }
        audit_log('security.emergency.unblock', ['object_type' => 'emergency_block', 'object_id' => (string)$id,
            'message' => "Undo of emergency block #{$id} ({$all['value']}) requested by {$actor}",
            'metadata' => ['block_id' => $id, 'firewalls' => array_map('intval', array_column($all['targets'], 'firewall_id'))]]);
        foreach ($all['targets'] as $t) {
            if (in_array($t['status'], ['queued', 'enforced', 'failed'], true)) {
                emergency_queue_removal($all, $t, 'undo');
            } else {
                db()->prepare("UPDATE emergency_block_targets SET status = 'removed', removed_at = NOW(), detail = 'Never applied here' WHERE id = ?")->execute([(int)$t['id']]);
            }
        }
        emergency_finalize_removal($id);
        return ['ok' => true, 'error' => ''];
    }

    /** Retry by hand: resend the removal to every firewall where it failed. Same permission and scope rule as undo. */
    function emergency_block_retry(int $id): array
    {
        if (!emergency_can_act()) {
            return ['ok' => false, 'error' => 'Your role does not permit emergency blocks', 'queued' => 0];
        }
        $b = emergency_block_get($id);
        if (!$b || $b['status'] !== 'removing') {
            return ['ok' => false, 'error' => 'No block being removed with that id', 'queued' => 0];
        }
        $all = emergency_block_get_all($id);
        foreach ($all['targets'] as $t) {
            if (!scope_can_firewall((int)$t['firewall_id'])) {
                audit_log('security.emergency.retry', ['object_type' => 'emergency_block', 'object_id' => (string)$id, 'success' => false,
                    'message' => "Retry of emergency block #{$id} refused: it covers firewalls outside the user's scope"]);
                return ['ok' => false, 'error' => 'This block also covers firewalls outside your access; ask someone who covers all of them', 'queued' => 0];
            }
        }
        $failed = array_filter($all['targets'], fn($t) => $t['status'] === 'remove_failed');
        if (!$failed) {
            return ['ok' => false, 'error' => 'Nothing to retry: every firewall has confirmed or is still being asked', 'queued' => 0];
        }
        $actor = function_exists('policy_actor') ? policy_actor() : (string)($_SESSION['username'] ?? 'system');
        audit_log('security.emergency.retry', ['object_type' => 'emergency_block', 'object_id' => (string)$id,
            'message' => "Removal of emergency block #{$id} ({$all['value']}) retried by {$actor}",
            'metadata' => ['block_id' => $id, 'firewalls' => array_map('intval', array_column($failed, 'firewall_id'))]]);
        $queued = 0;
        foreach ($failed as $t) {
            // A manual retry starts a fresh round of automatic retries.
            $t['remove_attempts'] = 0;
            $queued += emergency_queue_removal($all, $t, 'manual retry') ? 1 : 0;
        }
        return ['ok' => true, 'error' => '', 'queued' => $queued];
    }

    // --- reconciliation -----------------------------------------------------------------------------------------------

    /**
     * Fold command results into target states, retry failed removals, finish removals every firewall confirmed, and
     * expire blocks whose time is up (the firewalls remove the entries themselves; this keeps the record honest). Run
     * by cron/emergency_reconcile.php and on page views. System context: sees every block.
     */
    function emergency_reconcile(): array
    {
        $stats = ['enforced' => 0, 'failed' => 0, 'removed' => 0, 'remove_failed' => 0, 'retried' => 0, 'finished' => 0, 'expired' => 0];
        $blocks = [];
        $block = function (int $id) use (&$blocks): array {
            if (!isset($blocks[$id])) {
                $q = db()->prepare('SELECT id, value, status FROM emergency_blocks WHERE id = ?');
                $q->execute([$id]);
                $blocks[$id] = $q->fetch(PDO::FETCH_ASSOC) ?: ['id' => $id, 'value' => '', 'status' => ''];
            }
            return $blocks[$id];
        };
        $rows = db()->query("SELECT t.*, f.customer_id, c.status AS cmd_status, c.result AS cmd_result, r.id AS rm_id, r.status AS rm_status, r.result AS rm_result
                               FROM emergency_block_targets t
                               JOIN firewalls f ON f.id = t.firewall_id
                               LEFT JOIN firewall_commands c ON c.id = t.command_id
                               LEFT JOIN firewall_commands r ON r.id = t.remove_command_id
                              WHERE t.status IN ('queued', 'removing')")->fetchAll(PDO::FETCH_ASSOC);
        $touched = [];
        foreach ($rows as $t) {
            if ($t['status'] === 'queued') {
                if (preg_match('/^OPNMGR_EMERGENCY=(\w+)(.*)$/m', (string)$t['cmd_result'], $m)) {
                    $st = match ($m[1]) { 'ok' => 'enforced', 'not_ready' => 'not_ready', 'expired' => 'expired', default => 'failed' };
                    db()->prepare('UPDATE emergency_block_targets SET status = ?, detail = ?, confirmed_at = IF(? = "enforced", NOW(), confirmed_at) WHERE id = ?')
                        ->execute([$st, mb_substr(trim($m[1] === 'ok' ? 'The firewall confirmed the table contains the entry' : $m[1] . $m[2]), 0, 500), $st, (int)$t['id']]);
                    $stats[$st === 'enforced' ? 'enforced' : 'failed']++;
                } elseif (in_array($t['cmd_status'], ['failed', 'cancelled', 'expired', 'completed'], true)) {
                    db()->prepare("UPDATE emergency_block_targets SET status = 'failed', detail = ? WHERE id = ?")
                        ->execute(['The command ' . $t['cmd_status'] . ' without confirming the block', (int)$t['id']]);
                    $stats['failed']++;
                }
                continue;
            }
            // 'removing'
            $b = $block((int)$t['block_id']);
            $touched[(int)$t['block_id']] = true;
            if (preg_match('/^OPNMGR_EMERGENCY_REMOVE=(\w+)(.*)$/m', (string)$t['rm_result'], $m)) {
                if ($m[1] === 'ok') {
                    emergency_removal_confirmed($b, $t, trim('The firewall confirmed the removal ' . trim($m[2])));
                    $stats['removed']++;
                } else {
                    emergency_removal_failed($b, $t, (int)$t['remove_attempts'], 'The firewall reported: ' . trim($m[1] . $m[2]));
                    $stats['remove_failed']++;
                }
            } elseif ($t['rm_id'] === null) {
                emergency_removal_failed($b, $t, max(1, (int)$t['remove_attempts']), 'The removal command no longer exists');
                $stats['remove_failed']++;
            } elseif (in_array($t['rm_status'], ['failed', 'cancelled', 'expired', 'completed'], true)) {
                emergency_removal_failed($b, $t, max(1, (int)$t['remove_attempts']), 'The removal command ' . $t['rm_status'] . ' without confirming the removal');
                $stats['remove_failed']++;
            }
        }
        // Automatic retries, due and not exhausted, for blocks still being removed.
        $due = db()->query("SELECT t.*, f.customer_id FROM emergency_block_targets t JOIN emergency_blocks b ON b.id = t.block_id JOIN firewalls f ON f.id = t.firewall_id
                             WHERE b.status = 'removing' AND t.status = 'remove_failed' AND t.next_retry_at IS NOT NULL AND t.next_retry_at <= NOW()
                               AND t.remove_attempts < " . emergency_remove_max_attempts())->fetchAll(PDO::FETCH_ASSOC);
        foreach ($due as $t) {
            $b = $block((int)$t['block_id']);
            $touched[(int)$t['block_id']] = true;
            emergency_queue_removal($b, $t, 'automatic retry');
            $stats['retried']++;
        }
        foreach (db()->query("SELECT id FROM emergency_blocks WHERE status = 'removing'")->fetchAll(PDO::FETCH_COLUMN) as $id) {
            $stats['finished'] += emergency_finalize_removal((int)$id) ? 1 : 0;
        }
        // Expiry applies to active blocks only: a block being removed keeps its removal state until confirmed.
        $exp = db()->query("SELECT id FROM emergency_blocks WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()")->fetchAll(PDO::FETCH_COLUMN);
        foreach ($exp as $id) {
            $u = db()->prepare("UPDATE emergency_blocks SET status = 'expired' WHERE id = ? AND status = 'active'");
            $u->execute([(int)$id]);
            if ($u->rowCount() === 0) { continue; }
            db()->prepare("UPDATE emergency_block_targets SET status = 'expired', detail = 'Expired (the firewall removes the entry itself)'
                            WHERE block_id = ? AND status IN ('enforced', 'queued')")->execute([(int)$id]);
            $fws = db()->prepare('SELECT firewall_id FROM emergency_block_targets WHERE block_id = ?');
            $fws->execute([(int)$id]);
            audit_log('security.emergency.expire', ['actor_type' => 'system', 'object_type' => 'emergency_block', 'object_id' => (string)$id,
                'message' => "Emergency block #{$id} expired", 'metadata' => ['block_id' => (int)$id, 'firewalls' => array_map('intval', $fws->fetchAll(PDO::FETCH_COLUMN))]]);
            $stats['expired']++;
        }
        return $stats;
    }
}
