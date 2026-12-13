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
 *   - undo queues emergency_unblock everywhere the block was sent.
 *
 * Refused before anything is queued: special-use, private and over-broad ranges, the manager's addresses and the
 * firewalls' own addresses. Entries on the manual allow list are reported as conflicts.
 */

require_once __DIR__ . '/net.php';
require_once __DIR__ . '/reputation.php';
require_once __DIR__ . '/feeds.php';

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
        if (!$fw || platform_adapter($fw)->family() !== 'opnsense') {
            return ['ready' => false, 'reason' => 'Emergency blocking needs a verified OPNsense firewall'];
        }
        $base = policy_base_config($firewallId);
        if (!$base['ok']) {
            return ['ready' => false, 'reason' => 'No usable configuration backup to check'];
        }
        $doc = policy_dom_load($base['xml']);
        $x = $doc ? new DOMXPath($doc) : null;
        $alias = $x ? $x->query("//OPNsense/Firewall/Alias/aliases/alias[name='OPNMGR_EMERGENCY' and type='external']")->length : 0;
        $rules = 0;
        if ($x) {
            foreach ($x->query('//OPNsense/Firewall/Filter/rules/rule') as $r) {
                $src = $x->query('source_net', $r)->item(0)?->textContent;
                $dst = $x->query('destination_net', $r)->item(0)?->textContent;
                if ($x->query('action', $r)->item(0)?->textContent === 'block' && $x->query('enabled', $r)->item(0)?->textContent === '1'
                    && ($src === 'OPNMGR_EMERGENCY' || $dst === 'OPNMGR_EMERGENCY')) {
                    $rules++;
                }
            }
        }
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
            $dup = db()->prepare("SELECT COUNT(*) FROM emergency_blocks WHERE value = ? AND status = 'active'");
            $dup->execute([$value]);
            if ((int)$dup->fetchColumn() > 0) {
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
    function emergency_block_script(int $blockId, string $value, int $expiresEpoch): string
    {
        if (!preg_match('#^[0-9a-fA-F.:]+/\d{1,3}$#', $value)) {
            throw new InvalidArgumentException('emergency value is not canonical');
        }
        $test = emergency_test_address($value);
        $hook = emergency_boot_hook();
        $helper = emergency_expire_helper();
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
cat > /usr/local/etc/rc.syshook.d/start/61-opnmgr-emergency <<'OPNMGR_HOOK'
{$hook}
OPNMGR_HOOK
chmod 700 /usr/local/etc/rc.syshook.d/start/61-opnmgr-emergency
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

    /** Create the block and queue it on every ready firewall. Nothing is reported as enforced until a firewall confirms. */
    function emergency_block_create(array $in): array
    {
        $pv = emergency_preview($in);
        if (!$pv['ok']) {
            return ['ok' => false, 'errors' => $pv['errors'], 'id' => 0];
        }
        $actor = function_exists('policy_actor') ? policy_actor() : (string)($_SESSION['username'] ?? 'system');
        db()->prepare('INSERT INTO emergency_blocks (value, scope_type, scope_ids, reason, ticket, duration_seconds, expires_at, created_by) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$pv['value'], (string)$in['scope_type'], json_encode(array_values(array_map('intval', (array)($in['scope_ids'] ?? [])))),
                       mb_substr(trim((string)$in['reason']), 0, 500), mb_substr(trim((string)($in['ticket'] ?? '')), 0, 128) ?: null,
                       $pv['duration'], $pv['expires_at'], $actor]);
        $id = (int)db()->lastInsertId();
        $epoch = $pv['expires_at'] ? strtotime($pv['expires_at']) : 0;
        $queued = 0;
        foreach ($pv['firewalls'] as $f) {
            $status = 'not_ready';
            $cmdId = null;
            $detail = $f['reason'];
            if ($f['ready']) {
                $q = queue_firewall_command((int)$f['id'], emergency_block_script($id, $pv['value'], $epoch),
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
            if (function_exists('agent_wake')) { @agent_wake((int)$f['id']); }
        }
        audit_log('security.emergency.block', ['object_type' => 'emergency_block', 'object_id' => (string)$id,
            'message' => sprintf('Emergency block %s on %d firewall(s) (%s): %s', $pv['value'], $queued,
                                 $pv['expires_at'] ? 'until ' . $pv['expires_at'] : 'permanent', mb_substr(trim((string)$in['reason']), 0, 200)),
            'metadata' => ['scope_type' => $in['scope_type'], 'ticket' => $in['ticket'] ?? null, 'firewalls' => array_column($pv['firewalls'], 'id'),
                           'conflicts' => $pv['conflicts']]]);
        return ['ok' => true, 'errors' => [], 'id' => $id, 'queued' => $queued];
    }

    /** Undo: queue the removal wherever the block was sent. */
    function emergency_block_remove(int $id): array
    {
        $b = emergency_block_get($id);
        if (!$b || $b['status'] !== 'active') {
            return ['ok' => false, 'error' => 'No active block with that id'];
        }
        foreach ($b['targets'] as $t) {
            if (!scope_can_firewall((int)$t['firewall_id'])) {
                return ['ok' => false, 'error' => 'This block reaches firewalls outside your scope; ask someone who covers all of them'];
            }
        }
        $actor = function_exists('policy_actor') ? policy_actor() : (string)($_SESSION['username'] ?? 'system');
        db()->prepare("UPDATE emergency_blocks SET status = 'removed', removed_by = ?, removed_at = NOW() WHERE id = ?")->execute([$actor, $id]);
        foreach ($b['targets'] as $t) {
            if (in_array($t['status'], ['queued', 'enforced', 'failed'], true)) {
                $q = queue_firewall_command((int)$t['firewall_id'], emergency_unblock_script($id, $b['value']), sprintf('Undo emergency block %s (#%d)', $b['value'], $id),
                    ['is_raw' => false, 'action' => 'emergency_unblock', 'risk' => 'MEDIUM', 'parameters' => ['block_id' => $id, 'value' => $b['value']]]);
                db()->prepare("UPDATE emergency_block_targets SET status = ?, remove_command_id = ?, detail = ? WHERE id = ?")
                    ->execute([$q['ok'] ? 'removing' : 'failed', $q['ok'] ? $q['command_id'] : null,
                               $q['ok'] ? 'Removal sent; waiting for the firewall to confirm' : 'Removal could not be queued: ' . $q['error'], (int)$t['id']]);
            } else {
                db()->prepare("UPDATE emergency_block_targets SET status = 'removed', detail = 'Never applied here' WHERE id = ?")->execute([(int)$t['id']]);
            }
        }
        audit_log('security.emergency.unblock', ['object_type' => 'emergency_block', 'object_id' => (string)$id,
            'message' => "Emergency block {$b['value']} undone by {$actor}"]);
        return ['ok' => true, 'error' => ''];
    }

    function emergency_block_get(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM emergency_blocks WHERE id = ?');
        $q->execute([$id]);
        $b = $q->fetch(PDO::FETCH_ASSOC);
        if (!$b) {
            return null;
        }
        $t = db()->prepare('SELECT t.*, f.hostname FROM emergency_block_targets t JOIN firewalls f ON f.id = t.firewall_id WHERE t.block_id = ? ORDER BY f.hostname');
        $t->execute([$id]);
        $b['targets'] = $t->fetchAll(PDO::FETCH_ASSOC);
        return $b;
    }

    /** Blocks the user can see (any target in scope), newest first. */
    function emergency_block_list(bool $activeOnly = true, int $limit = 100): array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $q = db()->prepare("SELECT DISTINCT b.* FROM emergency_blocks b JOIN emergency_block_targets t ON t.block_id = b.id JOIN firewalls f ON f.id = t.firewall_id
                             WHERE {$w}" . ($activeOnly ? " AND b.status = 'active'" : '') . ' ORDER BY b.id DESC LIMIT ' . max(1, min(500, $limit)));
        $q->execute($p);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $b) { $out[] = emergency_block_get((int)$b['id']); }
        return $out;
    }

    /**
     * Fold command results into target states and expire blocks whose time is up (the firewalls remove the entries
     * themselves; this keeps the record honest). Run by cron/emergency_reconcile.php and on page views.
     */
    function emergency_reconcile(): array
    {
        $stats = ['enforced' => 0, 'failed' => 0, 'removed' => 0, 'expired' => 0];
        $rows = db()->query("SELECT t.*, c.status AS cmd_status, c.result AS cmd_result, r.status AS rm_status, r.result AS rm_result
                               FROM emergency_block_targets t
                               LEFT JOIN firewall_commands c ON c.id = t.command_id
                               LEFT JOIN firewall_commands r ON r.id = t.remove_command_id
                              WHERE t.status IN ('queued', 'removing')")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $t) {
            if ($t['status'] === 'queued') {
                if (preg_match('/^OPNMGR_EMERGENCY=(\w+)(.*)$/m', (string)$t['cmd_result'], $m)) {
                    $st = match ($m[1]) { 'ok' => 'enforced', 'not_ready' => 'not_ready', 'expired' => 'expired', default => 'failed' };
                    db()->prepare('UPDATE emergency_block_targets SET status = ?, detail = ?, confirmed_at = IF(? = "enforced", NOW(), confirmed_at) WHERE id = ?')
                        ->execute([$st, mb_substr(trim($m[1] === 'ok' ? 'The firewall confirmed the table contains the entry' : $m[1] . $m[2]), 0, 500), $st, (int)$t['id']]);
                    $stats[$st === 'enforced' ? 'enforced' : 'failed']++;
                } elseif (in_array($t['cmd_status'], ['failed', 'cancelled', 'expired'], true) || ($t['cmd_status'] === 'completed')) {
                    db()->prepare("UPDATE emergency_block_targets SET status = 'failed', detail = ? WHERE id = ?")
                        ->execute(['The command ' . $t['cmd_status'] . ' without confirming the block', (int)$t['id']]);
                    $stats['failed']++;
                }
            } elseif (preg_match('/^OPNMGR_EMERGENCY_REMOVE=(\w+)(.*)$/m', (string)$t['rm_result'], $m)) {
                db()->prepare('UPDATE emergency_block_targets SET status = ?, detail = ? WHERE id = ?')
                    ->execute([$m[1] === 'ok' ? 'removed' : 'failed', mb_substr(trim($m[1] . $m[2]), 0, 500), (int)$t['id']]);
                $stats['removed']++;
            }
        }
        $exp = db()->query("SELECT id FROM emergency_blocks WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW()")->fetchAll(PDO::FETCH_COLUMN);
        foreach ($exp as $id) {
            db()->prepare("UPDATE emergency_blocks SET status = 'expired' WHERE id = ?")->execute([(int)$id]);
            db()->prepare("UPDATE emergency_block_targets SET status = 'expired', detail = 'Expired (the firewall removes the entry itself)'
                            WHERE block_id = ? AND status IN ('enforced', 'queued')")->execute([(int)$id]);
            audit_log('security.emergency.expire', ['actor_type' => 'system', 'object_type' => 'emergency_block', 'object_id' => (string)$id,
                'message' => "Emergency block #{$id} expired"]);
            $stats['expired']++;
        }
        return $stats;
    }
}
