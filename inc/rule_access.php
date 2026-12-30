<?php
/**
 * Temporary access (Phase 2 item 10, docs/RULE_LIFECYCLE.md): a pass rule for a fixed window, e.g. four hours.
 *
 * A request names the firewall, the rule (interface, protocol, source, destination, port), the start in an explicit IANA
 * timezone and a duration. It is built as two planner deployments of one dedicated template (policy_templates.managed_by
 * = 'rule_access', one filter_rule component carrying the OPNManager marker):
 *
 *   activation   an ordinary apply deployment, planned against the newest validated backup;
 *   reversion    the template's removal (mode 'remove'), planned now against the PROJECTED configuration (the backup
 *                with the activation applied), so the approver sees both diffs.
 *
 * The two are bound by binding_hash: grant, firewall, customer, requester and requester scope, revision and content
 * hash, base backup and fingerprint, activation plan hash and diff, expected reversion diff and plan hash, start and
 * expiry (UTC epoch seconds) and timezone. Approval approves the activation deployment through
 * policy_deployment_approve() (approval hash, two-person rules) and records approval_hash = binding_hash: that is the
 * pre-approval of the reversion. Any later difference in the record refuses automatic action.
 *
 * cron/rule_lifecycle.php (rla_step) then:
 *   - requests a fresh backup 15 minutes before the start and starts the activation at the start (never earlier; the
 *     generic policy pages refuse to approve, start or schedule an access activation);
 *   - post-checks the activation from the read-back backup: the rule exists once, and a digest of every OTHER rule is
 *     recorded;
 *   - requests a fresh backup 15 minutes before expiry and, at expiry, rechecks: the record (binding), the firewall is
 *     online, a configuration read taken at expiry exists, the granted rule is unchanged, no other rule changed, the
 *     approver still holds approval rights, the firewall still belongs to the same customer, the revision is intact, and
 *     the interface still exists. Then it plans the removal from the real configuration, compares it with the
 *     pre-approved diff and only then binds the pre-approval and starts it;
 *   - marks the access 'revoked' only when a configuration read taken after the reversion no longer holds the rule.
 *
 * Anything else is 'unresolved': escalated once per cause as incident rule.access_unresolved (alert policy mutes are
 * honoured; the state stays on the page either way), never reported as revoked, and never extended: the expiry is part
 * of the binding, there is no extend operation, and a longer window is a new request with a new approval. An offline
 * firewall or a missing configuration read is retried automatically under the same pre-approval; a changed
 * configuration, rule, authorisation or dependency needs a person (Plan removal for review creates an ordinary removal
 * deployment that needs approval). A paused instance or one without the dispatch lease does nothing
 * (rule_lifecycle_step()). Maintenance windows only mute notifications; they never permit a change.
 *
 * Covered by tests/rule_lifecycle_test.php.
 *
 * @since 3.151.0 (proposed)
 */

require_once __DIR__ . '/rule_lifecycle.php';

const RLA_MAX_MINUTES = 10080;           // seven days
const RLA_MIN_MINUTES = 15;
const RLA_LEAD_SECONDS = 900;            // fresh backup this long before start and expiry
const RLA_READ_GRACE_SECONDS = 1800;     // wait this long after expiry for the configuration read before escalating
const RLA_ONLINE_SECONDS = 900;          // a check-in within this many seconds counts as online

if (!function_exists('rla_parse_local')) {
    /**
     * A local wall-clock time in an IANA timezone to UTC epoch seconds. A time that does not exist (the hour skipped when
     * clocks go forward) or exists twice (the hour repeated when they go back) is refused rather than guessed.
     * @return array{ok:bool, error:string, epoch:int, local:string}
     */
    function rla_parse_local(string $local, string $tz): array
    {
        $bad = fn(string $e) => ['ok' => false, 'error' => $e, 'epoch' => 0, 'local' => ''];
        if (!in_array($tz, DateTimeZone::listIdentifiers(), true)) {
            return $bad('Choose a timezone from the list (an IANA name such as America/New_York, or UTC)');
        }
        $zone = new DateTimeZone($tz);
        $norm = str_replace('T', ' ', trim($local));
        if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/', $norm)) {
            return $bad('Give the start as a date and time (YYYY-MM-DD HH:MM)');
        }
        $d = DateTimeImmutable::createFromFormat('!Y-m-d H:i', $norm, $zone);
        if (!$d) {
            return $bad('Not a valid date and time');
        }
        if ($d->format('Y-m-d H:i') !== $norm) {
            [$day] = explode(' ', $norm);
            $ok = DateTimeImmutable::createFromFormat('!Y-m-d', $day, $zone);
            return $bad($ok ? "{$norm} does not exist in {$tz} (the clocks skip it when daylight saving time starts); choose another time"
                            : 'Not a valid date and time');
        }
        $ts = $d->getTimestamp();
        foreach ([-3600, 3600] as $shift) {
            if ((new DateTimeImmutable('@' . ($ts + $shift)))->setTimezone($zone)->format('Y-m-d H:i') === $norm) {
                return $bad("{$norm} happens twice in {$tz} (the clocks go back); choose a time outside the repeated hour, or give the time in UTC");
            }
        }
        return ['ok' => true, 'error' => '', 'epoch' => $ts, 'local' => $norm];
    }

    /** An epoch in a timezone, e.g. "2027-03-14 05:30 EDT (UTC-04:00)". */
    function rla_format(int $epoch, string $tz): string
    {
        try {
            $zone = new DateTimeZone($tz);
        } catch (Throwable $e) {
            $zone = new DateTimeZone('UTC');
        }
        $d = (new DateTimeImmutable('@' . $epoch))->setTimezone($zone);
        return $d->format('Y-m-d H:i T') . ' (UTC' . $d->format('P') . ')';
    }

    /** Endpoint: any, an address, a network or an alias that exists in the configuration. */
    function rla_endpoint(string $v, array $aliases, bool $allowAny): ?string
    {
        $v = trim($v);
        if ($v === '' || strtolower($v) === 'any') { return $allowAny ? 'any' : null; }
        if (policy_valid_ip($v) || policy_valid_cidr($v)) { return strtolower($v); }
        return (policy_valid_alias_name($v) && isset($aliases[$v])) ? $v : null;
    }

    /**
     * Validate the rule of a request against the newest backup's interfaces and aliases.
     * @return array{ok:bool, errors:string[], spec:array}
     */
    function rla_spec(array $in, array $view): array
    {
        $errors = [];
        $iface = trim((string)($in['interface'] ?? ''));
        if (!policy_valid_iface_key($iface) || !isset($view['interfaces'][$iface])) { $errors[] = 'Choose an interface of this firewall'; }
        $proto = strtolower(trim((string)($in['protocol'] ?? 'tcp')));
        if (!in_array($proto, ['tcp', 'udp', 'tcp/udp', 'icmp', 'any'], true)) { $errors[] = 'Choose a protocol'; }
        $src = rla_endpoint((string)($in['source'] ?? ''), $view['aliases'] ?? [], false);
        if ($src === null) { $errors[] = 'The source must be an address, a network or an existing alias (temporary access never opens to any source)'; }
        $dst = rla_endpoint((string)($in['destination'] ?? ''), $view['aliases'] ?? [], true);
        if ($dst === null) { $errors[] = 'The destination must be any, an address, a network or an existing alias'; }
        $port = trim((string)($in['port'] ?? ''));
        if ($port !== '' && (!in_array($proto, ['tcp', 'udp', 'tcp/udp'], true) || !policy_valid_port($port))) {
            $errors[] = 'A port (or range a-b) is for TCP or UDP only';
        }
        $v6 = str_contains((string)$src, ':') || str_contains((string)$dst, ':');
        return ['ok' => !$errors, 'errors' => $errors, 'spec' => ['interface' => $iface, 'protocol' => $proto, 'source' => (string)$src,
                'destination' => (string)$dst, 'port' => $port, 'ipprotocol' => $v6 ? 'inet6' : 'inet']];
    }

    /** The template component for a grant. */
    function rla_component(int $grantId, array $spec, int $endsEpoch): array
    {
        return ['key' => 'access', 'type' => 'filter_rule', 'action' => 'pass', 'interfaces' => [$spec['interface']], 'direction' => 'in',
                'ipprotocol' => $spec['ipprotocol'], 'protocol' => $spec['protocol'], 'source' => $spec['source'], 'destination' => $spec['destination'],
                'destination_port' => $spec['port'], 'log' => true, 'position' => 'top',
                'description' => 'Temporary access #' . $grantId . ' until ' . gmdate('Y-m-d H:i', $endsEpoch) . ' UTC'];
    }

    /** A plan's changes reduced to what must match between the approved and the executed reversion. */
    function rla_norm_changes(array $changes): array
    {
        $out = [];
        foreach ($changes as $c) {
            if (($c['op'] ?? '') === 'unchanged') { continue; }
            $out[] = ['op' => (string)($c['op'] ?? ''), 'kind' => (string)($c['kind'] ?? ''), 'key' => (string)($c['key'] ?? '')];
        }
        usort($out, fn($a, $b) => [$a['kind'], $a['key'], $a['op']] <=> [$b['kind'], $b['key'], $b['op']]);
        return $out;
    }

    /** What binds a grant: any difference after approval refuses automatic action. */
    function rla_binding(array $g): string
    {
        $f = ['id', 'firewall_id', 'customer_id', 'requested_by', 'requested_scope', 'timezone', 'starts_epoch', 'ends_epoch', 'rule_spec', 'revision_id',
              'content_hash', 'activation_deployment_id', 'base_backup_id', 'base_fingerprint', 'activation_plan_hash', 'activation_changes',
              'reversion_changes', 'reversion_plan_hash'];
        $b = [];
        foreach ($f as $k) { $b[$k] = $g[$k] === null ? null : (string)$g[$k]; }
        return hash('sha256', policy_canonical_json($b));
    }

    function rla_get(int $id): ?array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $q = db()->prepare("SELECT g.*, f.hostname, f.customer_id AS fw_customer_id FROM rule_access_grants g JOIN firewalls f ON f.id = g.firewall_id WHERE g.id = ? AND {$w}");
        $q->execute(array_merge([$id], $p));
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** Unscoped read for the scheduler. */
    function rla_row(int $id): ?array
    {
        $q = db()->prepare('SELECT g.*, f.hostname, f.customer_id AS fw_customer_id FROM rule_access_grants g JOIN firewalls f ON f.id = g.firewall_id WHERE g.id = ?');
        $q->execute([$id]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function rla_list(?int $customerId = null, int $limit = 300, ?int $firewallId = null): array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $where = [$w];
        if ($customerId) { $where[] = 'f.customer_id = ?'; $p[] = $customerId; }
        if ($firewallId) { $where[] = 'g.firewall_id = ?'; $p[] = $firewallId; }
        $q = db()->prepare('SELECT g.*, f.hostname, c.name AS customer_name FROM rule_access_grants g JOIN firewalls f ON f.id = g.firewall_id
                       LEFT JOIN customers c ON c.id = f.customer_id WHERE ' . implode(' AND ', $where) . ' ORDER BY g.id DESC LIMIT ' . max(1, min(5000, $limit)));
        $q->execute($p);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    function rla_audit(array $g, string $action, string $message, array $meta = [], bool $success = true): void
    {
        audit_log('rule.access.' . $action, ['object_type' => 'rule_access_grant', 'object_id' => (string)$g['id'], 'firewall_id' => (int)$g['firewall_id'],
            'customer_id' => $g['customer_id'] !== null ? (int)$g['customer_id'] : null, 'success' => $success,
            'message' => "Temporary access #{$g['id']}: {$message}", 'metadata' => $meta]);
    }

    function rla_update(int $id, array $cols): void
    {
        $set = implode(', ', array_map(fn($c) => "`{$c}` = ?", array_keys($cols)));
        db()->prepare("UPDATE rule_access_grants SET {$set} WHERE id = ?")->execute([...array_values($cols), $id]);
    }

    /**
     * Request temporary access. Plans the activation (a deployment, not approved) and the reversion (on the projected
     * configuration), and binds them. Callers check rule.access.request; customer scope is enforced here.
     * @return array{ok:bool, errors:string[], id:int}
     */
    function rla_request(int $firewallId, array $in, ?int $now = null): array
    {
        $now ??= time();
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'id' => 0];
        $fw = scope_can_firewall($firewallId) ? platform_firewall($firewallId) : null;
        if (!$fw) { return $fail(['Firewall not found']); }
        $root = rules_editor_root($fw, $err);
        if ($root === null) { return $fail([(string)$err]); }
        $view = rules_viewer_build((string)policy_base_config($firewallId)['xml']);
        $spec = rla_spec($in, $view);
        $errors = $spec['errors'];
        $tz = (string)($in['timezone'] ?? '');
        $t = rla_parse_local((string)($in['starts_local'] ?? ''), $tz);
        if (!$t['ok']) { $errors[] = $t['error']; }
        $minutes = (int)($in['duration_minutes'] ?? 0);
        if ($minutes < RLA_MIN_MINUTES || $minutes > RLA_MAX_MINUTES) { $errors[] = 'The duration is 15 minutes to 7 days'; }
        if ($t['ok'] && ($t['epoch'] < $now - 300 || $t['epoch'] > $now + 30 * 86400)) { $errors[] = 'The start must be between now and 30 days ahead'; }
        $reason = trim((string)($in['reason'] ?? ''));
        if ($reason === '' || mb_strlen($reason) > 1000) { $errors[] = 'Give the reason (at most 1000 characters)'; }
        $auth = trim((string)($in['customer_authorization'] ?? ''));
        if ($auth === '' || mb_strlen($auth) > 1000) { $errors[] = 'Record who at the customer authorised this access, and how (at most 1000 characters)'; }
        $ticket = rlc_ticket($in, $firewallId);
        if (!$ticket['ok']) { $errors[] = $ticket['error']; }
        if ($errors) { return $fail($errors); }

        $ends = $t['epoch'] + $minutes * 60;
        $scope = scope_customer_ids();
        db()->prepare('INSERT INTO rule_access_grants (firewall_id, customer_id, requested_by, requested_scope, requested_at, timezone, starts_local, starts_epoch, ends_epoch,
                              duration_minutes, rule_spec, reason, customer_authorization, ticket_link_id, ticket_ref, ticket_url, status)
                       VALUES (?,?,?,?,NOW(),?,?,?,?,?,?,?,?,?,?,?, "requested")')
            ->execute([$firewallId, $fw['customer_id'], rlc_actor(), $scope === null ? 'all' : mb_substr(implode(',', $scope), 0, 255), $tz, $t['local'],
                       $t['epoch'], $ends, $minutes, json_encode($spec['spec'], JSON_UNESCAPED_SLASHES), $reason, $auth, $ticket['link_id'], $ticket['ref'], $ticket['url']]);
        $id = (int)db()->lastInsertId();
        $g = rla_row($id);
        $abort = function (string $why) use ($id, $g): array {
            rla_update($id, ['status' => 'cancelled', 'detail' => mb_substr('Not planned: ' . $why, 0, 500)]);
            rla_audit($g, 'request', 'not planned: ' . $why, [], false);
            return ['ok' => false, 'errors' => [$why], 'id' => $id];
        };
        $tpl = policy_template_create('Temporary access #' . $id . ': firewall #' . $firewallId,
            'Temporary access on ' . $fw['hostname'] . ' (Rule lifecycle). Approved, started and reverted only from Rule lifecycle.',
            ['variables' => [], 'components' => [rla_component($id, $spec['spec'], $ends)]]);
        if (!$tpl['ok']) { return $abort($tpl['error']); }
        db()->prepare("UPDATE policy_templates SET managed_by = 'rule_access' WHERE id = ?")->execute([$tpl['id']]);
        $pub = policy_revision_publish((int)$tpl['revision_id']);
        if (!$pub['ok']) { return $abort(implode('; ', $pub['errors'])); }
        $dep = policy_deployment_create((int)$tpl['revision_id'], [$firewallId], "Temporary access #{$id}: activation");
        if (!$dep['ok']) { return $abort($dep['error']); }
        rla_update($id, ['template_id' => $tpl['id'], 'revision_id' => $tpl['revision_id'], 'activation_deployment_id' => $dep['id']]);
        $c = rla_compute($id);
        rla_audit(rla_row($id), 'request', 'requested on ' . $fw['hostname'] . ' from ' . rla_format($t['epoch'], $tz) . ' for ' . $minutes . ' minutes'
            . ($c['ok'] ? '' : ' (not yet approvable: ' . implode('; ', $c['errors']) . ')'),
            ['spec' => $spec['spec'], 'starts_utc' => gmdate('c', $t['epoch']), 'ends_utc' => gmdate('c', $ends), 'timezone' => $tz, 'activation_deployment_id' => $dep['id']]);
        return ['ok' => true, 'errors' => $c['ok'] ? [] : $c['errors'], 'id' => $id];
    }

    /**
     * The activation planned on the newest backup and the reversion planned on its result (the projected configuration).
     * @return array{errors:string[], base:array, activation:?array, reversion:?array, content_hash:?string}
     */
    function rla_plan_pair(array $fw, int $revisionId): array
    {
        $out = ['errors' => [], 'base' => policy_base_config((int)$fw['id']), 'activation' => null, 'reversion' => null, 'content_hash' => null];
        $ca = policy_context($fw, $revisionId, 'apply');
        $cr = policy_context($fw, $revisionId, 'remove');
        $out['content_hash'] = $ca['revision']['content_hash'] ?? null;
        if (!$out['base']['ok']) {
            $out['errors'][] = 'No usable configuration backup: ' . $out['base']['error'];
            return $out;
        }
        if (!$ca['ok'] || !$cr['ok']) {
            $out['errors'] = array_merge($ca['errors'], $cr['errors']);
            return $out;
        }
        $pa = policy_plan($out['base']['xml'], $ca['ctx']);
        if (!$pa['ok'] || $pa['blockers'] || $pa['xml'] === null) {
            $out['errors'][] = 'The activation does not plan: ' . implode('; ', array_merge($pa['errors'], $pa['blockers']) ?: ['no change']);
            return $out;
        }
        $out['activation'] = $pa;
        $pr = policy_plan($pa['xml'], $cr['ctx']);
        if (!$pr['ok'] || $pr['blockers'] || !$pr['change_count']) {
            $out['errors'][] = 'The reversion does not plan on the projected configuration: ' . implode('; ', array_merge($pr['errors'], $pr['blockers']) ?: ['no change']);
            return $out;
        }
        $out['reversion'] = $pr;
        return $out;
    }

    /**
     * (Re)compute the expected diffs and the binding from the newest backup: the activation as planned for its deployment
     * target, and the reversion planned on the projected configuration. @return array{ok:bool, errors:string[]}
     */
    function rla_compute(int $id): array
    {
        $g = rla_row($id);
        $fw = $g ? platform_firewall((int)$g['firewall_id']) : null;
        if (!$g || !$fw) { return ['ok' => false, 'errors' => ['Not found']]; }
        $pp = rla_plan_pair($fw, (int)$g['revision_id']);
        $errors = $pp['errors'];
        $pa = $pp['activation'];
        $pr = $pp['reversion'];
        $dep = policy_deployment_get((int)$g['activation_deployment_id']);
        $t = $dep['targets'][0] ?? null;
        if ($pa && $t && (string)$t['plan_hash'] !== (string)$pa['plan_hash']) {
            $errors[] = 'The activation deployment was planned from another backup; use Re-plan';
        }
        if ($t && ($t['status'] !== 'planned' || (int)$t['approvable'] !== 1)) {
            $bl = json_decode((string)$t['blockers'], true) ?: [];
            $errors[] = 'The activation is not approvable yet (' . $t['status'] . ')' . ($bl ? ': ' . implode('; ', $bl) : '');
        }
        rla_update($id, ['base_backup_id' => $pp['base']['backup']['id'] ?? null, 'base_fingerprint' => $pa['base_fingerprint'] ?? null,
                         'activation_plan_hash' => $pa['plan_hash'] ?? null,
                         'activation_changes' => $pa ? json_encode(rla_norm_changes($pa['changes']), JSON_UNESCAPED_SLASHES) : null,
                         'reversion_changes' => $pr ? json_encode(rla_norm_changes($pr['changes']), JSON_UNESCAPED_SLASHES) : null,
                         'reversion_plan_hash' => $pr['plan_hash'] ?? null, 'content_hash' => $pp['content_hash']]);
        $g = rla_row($id);
        rla_update($id, ['binding_hash' => rla_binding($g), 'detail' => $errors ? mb_substr(implode('; ', $errors), 0, 500) : 'Planned; waiting for approval']);
        return ['ok' => !$errors, 'errors' => $errors];
    }

    /** Re-plan a request (e.g. after a fresh backup): the person re-planning counts as a planner for two-person approval. */
    function rla_replan(int $id): array
    {
        $g = rla_get($id);
        if (!$g || $g['status'] !== 'requested') { return ['ok' => false, 'errors' => ['Only a request waiting for approval can be re-planned']]; }
        $dep = policy_deployment_get((int)$g['activation_deployment_id']);
        foreach ($dep['targets'] ?? [] as $t) {
            if (in_array($t['status'], ['planned', 'blocked', 'stale'], true)) { policy_replan_target((int)$t['id']); }
        }
        policy_deployment_add_planner((int)$g['activation_deployment_id'], rlc_actor());
        $c = rla_compute($id);
        rla_audit($g, 'replan', 're-planned' . ($c['ok'] ? '' : ': ' . implode('; ', $c['errors'])));
        return $c;
    }

    /**
     * Approve a request: the activation deployment through policy_deployment_approve() (its approval hash and two-person
     * rules), and the reversion as pre-approved by recording approval_hash = binding_hash.
     * @return array{ok:bool, error:string}
     */
    function rla_approve(int $id, ?int $now = null): array
    {
        $now ??= time();
        $g = rla_get($id);
        if (!$g || $g['status'] !== 'requested') { return ['ok' => false, 'error' => 'Only a request waiting for approval can be approved']; }
        if (!can('rule.access.approve') || !can('template.approve') || !can('template.apply')) {
            return ['ok' => false, 'error' => 'Approving temporary access needs rule.access.approve, template.approve and template.apply'];
        }
        if ((int)$g['ends_epoch'] <= $now) { return ['ok' => false, 'error' => 'The access window has already ended; request it again']; }
        if (!$g['binding_hash'] || !hash_equals((string)$g['binding_hash'], rla_binding($g)) || !$g['reversion_changes'] || !$g['activation_plan_hash']) {
            return ['ok' => false, 'error' => 'The request is not fully planned or changed after it was planned; use Re-plan'];
        }
        $dep = policy_deployment_get((int)$g['activation_deployment_id']);
        $t = $dep['targets'][0] ?? null;
        if (!$t || count($dep['targets']) !== 1 || (int)$t['firewall_id'] !== (int)$g['firewall_id'] || $t['status'] !== 'planned'
            || (string)$t['plan_hash'] !== (string)$g['activation_plan_hash'] || (string)$t['base_fingerprint'] !== (string)$g['base_fingerprint']) {
            return ['ok' => false, 'error' => 'The activation plan is not the one that was requested (or not approvable); use Re-plan'];
        }
        $a = policy_deployment_approve((int)$g['activation_deployment_id'], true);
        if (!$a['ok']) {
            rla_audit($g, 'approve', 'approval refused: ' . $a['error'], [], false);
            return ['ok' => false, 'error' => $a['error']];
        }
        rla_update($id, ['status' => 'scheduled', 'approved_by' => rlc_actor(), 'approved_at' => date('Y-m-d H:i:s', $now), 'approval_hash' => $g['binding_hash'],
                         'detail' => 'Approved; activation at ' . rla_format((int)$g['starts_epoch'], (string)$g['timezone'])]);
        rla_audit($g, 'approve', 'approved with its reversion at ' . gmdate('Y-m-d H:i', (int)$g['ends_epoch']) . ' UTC',
            ['binding_hash' => $g['binding_hash'], 'activation_deployment_id' => (int)$g['activation_deployment_id'],
             'activation_changes' => json_decode((string)$g['activation_changes'], true), 'reversion_changes' => json_decode((string)$g['reversion_changes'], true)]);
        return ['ok' => true, 'error' => ''];
    }

    /** Reject (requested) or cancel (requested or scheduled, before activation). Nothing was applied. */
    function rla_withdraw(int $id, string $how, string $note): array
    {
        $g = rla_get($id);
        $allowed = $how === 'rejected' ? ['requested'] : ['requested', 'scheduled'];
        if (!$g || !in_array($g['status'], $allowed, true)) { return ['ok' => false, 'error' => 'Only a request that has not been activated can be ' . $how]; }
        if ($g['activation_deployment_id']) { policy_deployment_cancel((int)$g['activation_deployment_id']); }
        $d = policy_deployment_get((int)$g['activation_deployment_id']);
        if ($d && !in_array($d['status'], ['cancelled', 'planned'], true)) {
            return ['ok' => false, 'error' => 'The activation is already under way; it is reverted at expiry'];
        }
        rla_update($id, ['status' => $how, 'detail' => mb_substr(ucfirst($how) . ($note !== '' ? ': ' . $note : ''), 0, 500)]);
        rla_audit($g, $how === 'rejected' ? 'reject' : 'cancel', $how . ($note !== '' ? ': ' . mb_substr($note, 0, 200) : ''));
        return ['ok' => true, 'error' => ''];
    }

    /** The grant's own rule in a rule viewer model: [count, fingerprint of the single match or ''] */
    function rla_find_rule(array $view, int $templateId): array
    {
        $hits = [];
        foreach (rlc_inventory($view) + rla_unidentified_rules($view) as $r) {
            $m = policy_parse_marker($r['description']);
            if ($m && $m[0] === $templateId && $m[1] === 'access') { $hits[] = $r; }
        }
        return [count($hits), count($hits) === 1 ? $hits[0]['fingerprint'] : ''];
    }

    /** Filter rules without an identity (counted for the marker search only). */
    function rla_unidentified_rules(array $view): array
    {
        $out = [];
        foreach ($view['filter'] ?? [] as $i => $r) {
            if (rlc_ref((string)($r['id'] ?? '')) !== '') { continue; }
            $row = $r;
            unset($row['position'], $row['sequence']);
            $out['noid|' . $i] = ['description' => (string)($r['description'] ?? ''), 'fingerprint' => hash('sha256', (string)json_encode($row))];
        }
        return $out;
    }

    /** Digest of every rule other than the grant's own: any difference means the firewall changed meanwhile. */
    function rla_digest(array $view, int $templateId): string
    {
        $parts = [];
        foreach (rlc_inventory($view) + rla_unidentified_rules($view) as $k => $r) {
            $m = policy_parse_marker($r['description']);
            if ($m && $m[0] === $templateId) { continue; }
            $parts[$k] = $r['fingerprint'];
        }
        ksort($parts);
        return hash('sha256', (string)json_encode($parts));
    }

    /** A readable, validated backup's XML by id, or null. */
    function rla_backup_xml(int $backupId): ?string
    {
        $x = drift_load_backup_xml($backupId);
        return $x['ok'] ? (string)$x['xml'] : null;
    }

    /** The newest readable validated backup with id >= $minId (a configuration read taken after a given point). */
    function rla_backup_after(int $firewallId, int $minId): ?array
    {
        $q = db()->prepare('SELECT id, uploaded_at, created_at FROM backups WHERE firewall_id = ? AND id >= ? AND validated = 1 AND storage_path IS NOT NULL ORDER BY id DESC LIMIT 20');
        $q->execute([$firewallId, $minId]);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $b) {
            $xml = rla_backup_xml((int)$b['id']);
            if ($xml !== null) { return $b + ['xml' => $xml]; }
        }
        return null;
    }

    function rla_online(int $firewallId): array
    {
        $fw = rlc_firewall($firewallId);
        $seen = $fw && $fw['last_checkin'] ? strtotime((string)$fw['last_checkin']) : false;
        $ok = $fw && $fw['status'] === 'online' && $seen !== false && time() - $seen <= RLA_ONLINE_SECONDS;
        return ['ok' => (bool)$ok, 'last_checkin' => $fw['last_checkin'] ?? null];
    }

    /** Flag unresolved access and escalate once per cause. Never marks anything revoked. */
    function rla_unresolved(array $g, string $code, string $reason): void
    {
        if ($g['status'] === 'unresolved' && $g['unresolved_code'] === $code) {
            return;
        }
        $inc = rlc_raise('rule.access_unresolved', (int)$g['firewall_id'], 'access_grant:' . (int)$g['id'], true,
            'Temporary access #' . $g['id'] . ' on ' . $g['hostname'] . ' not confirmed revoked', $reason . ' The access may still be in place.');
        rla_update((int)$g['id'], ['status' => 'unresolved', 'unresolved_code' => $code, 'unresolved_reason' => mb_substr($reason, 0, 500),
            'escalated_at' => date('Y-m-d H:i:s'), 'incident_id' => $inc['id'] ?: ($g['incident_id'] ?? null),
            'detail' => mb_substr('Unresolved: ' . $reason . ($inc['id'] ? '' : ' (no incident: ' . $inc['note'] . ')'), 0, 500)]);
        rla_audit($g, 'unresolved', $reason, ['code' => $code, 'incident_id' => $inc['id'] ?: null, 'escalation_note' => $inc['note'] ?: null], false);
    }

    /** Activation outcome and post-check. */
    function rla_check_activation(array $g): string
    {
        $dep = policy_deployment_get((int)$g['activation_deployment_id']);
        $t = $dep['targets'][0] ?? null;
        if (!$t) { return 'waiting'; }
        if ($t['status'] === 'succeeded') {
            $b = rla_backup_after((int)$g['firewall_id'], (int)($t['verify_backup_id'] ?? 0));
            if ($b === null) {
                rla_unresolved($g, 'post_check', 'The activation reported success but no configuration read after it could be loaded.');
                return 'unresolved';
            }
            $view = rules_viewer_build($b['xml']);
            [$n, $fp] = rla_find_rule($view, (int)$g['template_id']);
            if ($n !== 1) {
                rla_unresolved($g, 'post_check', "Post-check: configuration backup #{$b['id']} holds {$n} copies of the temporary rule (expected 1).");
                return 'unresolved';
            }
            rla_update((int)$g['id'], ['status' => 'active', 'active_backup_id' => $b['id'], 'active_digest' => rla_digest($view, (int)$g['template_id']),
                'rule_fingerprint' => $fp, 'post_check_at' => date('Y-m-d H:i:s'),
                'post_check_detail' => "Rule present once in configuration backup #{$b['id']}", 'detail' => 'Active until ' . rla_format((int)$g['ends_epoch'], (string)$g['timezone'])]);
            rla_audit($g, 'active', "activation confirmed by configuration backup #{$b['id']}", ['backup_id' => (int)$b['id']]);
            return 'active';
        }
        $ended = in_array($t['status'], ['failed', 'rolled_back', 'cancelled'], true)
              || (in_array($t['status'], ['stale', 'blocked', 'skipped', 'planned'], true) && !in_array($dep['status'], ['running', 'approved'], true));
        if ($ended) {
            if ($t['status'] === 'failed' && $t['applied_at'] !== null) {
                rla_unresolved($g, 'activation_uncertain', 'The activation failed after it reached the firewall (' . mb_substr((string)$t['detail'], 0, 200) . ').');
                return 'unresolved';
            }
            rla_update((int)$g['id'], ['status' => 'activation_failed', 'detail' => mb_substr('Not activated: ' . $t['status'] . ' ' . (string)$t['detail'], 0, 500)]);
            rla_audit($g, 'activation_failed', 'not activated (' . $t['status'] . ')', [], false);
            return 'activation_failed';
        }
        return 'waiting';
    }

    /**
     * The configuration read an expiry decision is made on: the newest validated backup, newer than the activation read,
     * taken no earlier than 15 minutes before expiry and fresh. Requests one when missing.
     * @return array{state:string, base:?array, problem:?array}  state 'ok' | 'waiting' | 'problem'
     */
    function rla_expiry_read(array $g, int $now): array
    {
        $fwId = (int)$g['firewall_id'];
        $base = policy_base_config($fwId);
        $bt = $base['ok'] ? strtotime((string)($base['backup']['uploaded_at'] ?: $base['backup']['created_at'])) : false;
        $usable = $base['ok'] && $base['fresh'] && $bt !== false && (int)$base['backup']['id'] > (int)$g['active_backup_id']
                  && $bt >= (int)$g['ends_epoch'] - RLA_LEAD_SECONDS;
        if ($usable) {
            return ['state' => 'ok', 'base' => $base, 'problem' => null];
        }
        $asked = $g['expiry_backup_requested_at'] ? strtotime((string)$g['expiry_backup_requested_at']) : false;
        if ($asked === false || $now - $asked > RLA_READ_GRACE_SECONDS) {
            policy_request_backup($fwId, 'Configuration read at the expiry of temporary access #' . $g['id']);
            rla_update((int)$g['id'], ['expiry_backup_requested_at' => date('Y-m-d H:i:s', $now)]);
        }
        if ($now < (int)$g['ends_epoch'] + RLA_READ_GRACE_SECONDS) {
            if ($g['status'] !== 'unresolved') { rla_update((int)$g['id'], ['detail' => 'Expired; waiting for a configuration read taken at expiry']); }
            return ['state' => 'waiting', 'base' => null, 'problem' => null];
        }
        return ['state' => 'problem', 'base' => null,
                'problem' => ['no_config_read', 'No configuration read was received at expiry, so the reversion cannot be checked against the firewall.']];
    }

    /** Why the pre-approval no longer holds on this configuration, as [code, reason], or null. */
    function rla_expiry_problem(array $g, array $base, array $view): ?array
    {
        $tpl = (int)$g['template_id'];
        $bid = (int)$base['backup']['id'];
        [$n, $fp] = rla_find_rule($view, $tpl);
        if ($n !== 1 || !hash_equals((string)$g['rule_fingerprint'], $fp)) {
            return ['rule_changed', "The temporary rule was changed or removed outside OPNManager after activation (found {$n} copies in backup #{$bid}); confirm and plan by hand."];
        }
        if (!hash_equals((string)$g['active_digest'], rla_digest($view, $tpl))) {
            return ['config_changed', "Other rules on the firewall changed after the access was activated (backup #{$bid}); the pre-approved reversion is not used. Plan the removal for review."];
        }
        $why = rla_authorization_problems($g);
        if ($why) {
            return ['authorization', 'The pre-approval no longer holds: ' . implode('; ', $why) . '.'];
        }
        $spec = json_decode((string)$g['rule_spec'], true) ?: [];
        if (!isset($view['interfaces'][$spec['interface'] ?? ''])) {
            return ['dependency', 'The interface ' . ($spec['interface'] ?? '?') . ' no longer exists on the firewall.'];
        }
        return null;
    }

    /** Approver still entitled, firewall still the same customer's, revision intact. @return string[] */
    function rla_authorization_problems(array $g): array
    {
        $q = db()->prepare('SELECT role, is_active FROM users WHERE username = ?');
        $q->execute([$g['approved_by']]);
        $ap = $q->fetch(PDO::FETCH_ASSOC);
        $rev = policy_revision_get((int)$g['revision_id']);
        $fw = rlc_firewall((int)$g['firewall_id']);
        $why = [];
        if (!$ap || (int)$ap['is_active'] !== 1 || !in_array($ap['role'], opnmgr_permission_matrix()['template.approve'] ?? [], true)) {
            $why[] = 'the approver no longer holds approval rights';
        }
        if (!$fw || (string)$fw['customer_id'] !== (string)$g['customer_id']) {
            $why[] = 'the firewall now belongs to another customer';
        }
        if (!$rev || !$rev['integrity_ok'] || $rev['status'] !== 'published' || (string)$rev['content_hash'] !== (string)$g['content_hash']) {
            $why[] = 'the access revision is no longer intact';
        }
        return $why;
    }

    /**
     * Plan the removal from the real configuration; when it equals the approved reversion, bind the pre-approval to it
     * (the policy approval hash of that target) and start it. @return array{state:string, problem:?array}
     */
    function rla_start_reversion(array $g, array $base): array
    {
        $dep = policy_deployment_create((int)$g['revision_id'], [(int)$g['firewall_id']], "Temporary access #{$g['id']}: reversion at expiry", ['mode' => 'remove']);
        if (!$dep['ok']) {
            return ['state' => 'problem', 'problem' => ['reversion_plan', 'The reversion could not be planned: ' . $dep['error']]];
        }
        rla_update((int)$g['id'], ['reversion_deployment_id' => $dep['id']]);
        $d = policy_deployment_get((int)$dep['id']);
        $t = $d['targets'][0] ?? null;
        $plan = $t ? (json_decode((string)$t['plan_json'], true) ?: []) : [];
        $same = $t && $t['status'] === 'planned' && (int)$t['approvable'] === 1
                && rla_norm_changes($plan['changes'] ?? []) === (json_decode((string)$g['reversion_changes'], true) ?: []);
        if (!$same) {
            $bl = $t ? (json_decode((string)$t['blockers'], true) ?: []) : [];
            return ['state' => 'problem', 'problem' => ['reversion_plan', "The reversion planned at expiry (deployment #{$dep['id']}) differs from the approved one or is not approvable"
                . ($bl ? ': ' . implode('; ', $bl) : '') . '; it waits for review.']];
        }
        $rev = policy_revision_get((int)$g['revision_id']);
        $by = mb_substr($g['approved_by'] . ' (pre-approved #' . $g['id'] . ')', 0, 64);
        db()->prepare('UPDATE policy_deployment_targets SET status = "approved", approval_hash = ?, approved_plan_hash = plan_hash, approved_fingerprint = base_fingerprint,
                              approved_by = ?, approved_at = NOW() WHERE id = ? AND status = "planned"')
            ->execute([policy_approval_hash($t, $d, (string)$rev['content_hash']), $by, $t['id']]);
        db()->prepare('UPDATE policy_deployments SET status = "approved", approved_by = ?, approved_at = NOW() WHERE id = ? AND status = "planned"')->execute([$by, $dep['id']]);
        $x = policy_deployment_execute((int)$dep['id'], true);
        if (!$x['ok']) {
            return ['state' => 'problem', 'problem' => ['reversion_failed', "The reversion (deployment #{$dep['id']}) could not start: " . ($x['error'] ?? 'unknown')]];
        }
        rla_update((int)$g['id'], ['status' => 'reverting', 'detail' => "Reverting at expiry (deployment #{$dep['id']}); revoked only once a later configuration read confirms it"]);
        rla_audit($g, 'reverting', "reversion started under the pre-approval (deployment #{$dep['id']})", ['reversion_deployment_id' => (int)$dep['id'], 'base_backup_id' => (int)$base['backup']['id']]);
        return ['state' => 'reverting', 'problem' => null];
    }

    /**
     * Expiry: recheck everything the pre-approval was bound to, then plan the reversion from the real configuration and
     * start it only when it matches the approved diff. Anything else is unresolved (escalated once per cause).
     */
    function rla_expire(array $g, int $now): string
    {
        $problem = null;
        $on = rla_online((int)$g['firewall_id']);
        if (!$g['approval_hash'] || !hash_equals((string)$g['approval_hash'], rla_binding($g))) {
            $problem = ['binding', 'The access record differs from what was approved; nothing is reverted or extended automatically.'];
        } elseif (!$on['ok']) {
            $problem = ['offline', 'The firewall is offline at expiry (last check-in ' . ($on['last_checkin'] ?? 'never') . '); the reversion is retried when it is back and unchanged.'];
        } else {
            $read = rla_expiry_read($g, $now);
            if ($read['state'] === 'waiting') { return 'waiting'; }
            $problem = $read['problem'];
            if ($read['state'] === 'ok') {
                $problem = rla_expiry_problem($g, $read['base'], rules_viewer_build($read['base']['xml']));
                if ($problem === null) {
                    $started = rla_start_reversion($g, $read['base']);
                    $problem = $started['problem'];
                }
            }
        }
        if ($problem !== null) {
            rla_unresolved($g, $problem[0], $problem[1]);
            return 'unresolved';
        }
        return 'reverting';
    }

    /** Reversion outcome; revoked only when a configuration read after the reversion no longer holds the rule. */
    function rla_check_reversion(array $g): string
    {
        $dep = policy_deployment_get((int)$g['reversion_deployment_id']);
        $t = $dep['targets'][0] ?? null;
        if (!$t) { return 'waiting'; }
        if ($t['status'] === 'succeeded') {
            $b = rla_backup_after((int)$g['firewall_id'], (int)($t['verify_backup_id'] ?? 0) ?: PHP_INT_MAX);
            if ($b === null) { return 'waiting'; }
            [$n] = rla_find_rule(rules_viewer_build($b['xml']), (int)$g['template_id']);
            if ($n !== 0) {
                rla_unresolved($g, 'still_present', "The reversion reported success but configuration backup #{$b['id']} still holds the temporary rule.");
                return 'unresolved';
            }
            rla_update((int)$g['id'], ['status' => 'revoked', 'revoked_confirmed_backup_id' => $b['id'], 'revoked_at' => date('Y-m-d H:i:s'),
                'detail' => "Revoked: configuration backup #{$b['id']} no longer holds the rule"]);
            alert_resolve('rule.access_unresolved', (int)$g['firewall_id'], 'access_grant:' . (int)$g['id'], 'revocation confirmed by a configuration read');
            rla_audit($g, 'revoked', "revocation confirmed by configuration backup #{$b['id']}", ['backup_id' => (int)$b['id'], 'reversion_deployment_id' => (int)$dep['id']]);
            return 'revoked';
        }
        if (in_array($t['status'], ['failed', 'rolled_back', 'cancelled', 'stale', 'blocked', 'skipped'], true)
            || ($t['status'] === 'planned' && $g['status'] === 'reverting')) {
            rla_unresolved($g, 'reversion_failed', "The reversion (deployment #{$dep['id']}) ended {$t['status']}" . ($t['detail'] ? ': ' . mb_substr((string)$t['detail'], 0, 200) : '') . '.');
            return 'unresolved';
        }
        return 'waiting';
    }

    /** Unresolved access: plan the removal as an ordinary deployment for review (approval needed on the deployment page). */
    function rla_plan_removal(int $id): array
    {
        $g = rla_get($id);
        if (!$g || $g['status'] !== 'unresolved') { return ['ok' => false, 'error' => 'Only unresolved access can be planned for removal here']; }
        if ($g['reversion_deployment_id']) {
            $d = policy_deployment_get((int)$g['reversion_deployment_id']);
            if ($d && in_array($d['status'], ['planned', 'approved', 'running'], true)) {
                return ['ok' => false, 'error' => "Deployment #{$d['id']} is already waiting; review it on the deployment page"];
            }
        }
        $dep = policy_deployment_create((int)$g['revision_id'], [(int)$g['firewall_id']], "Temporary access #{$g['id']}: removal for review", ['mode' => 'remove']);
        if (!$dep['ok']) { return ['ok' => false, 'error' => $dep['error']]; }
        rla_update($id, ['reversion_deployment_id' => $dep['id'], 'detail' => mb_substr("Unresolved; removal planned for review as deployment #{$dep['id']}", 0, 500)]);
        rla_audit($g, 'removal_planned', "removal planned for review as deployment #{$dep['id']}", ['deployment_id' => (int)$dep['id']]);
        return ['ok' => true, 'error' => '', 'deployment_id' => (int)$dep['id']];
    }

    /** Re-run the expiry checks of unresolved access now (e.g. after the firewall came back). */
    function rla_recheck(int $id, ?int $now = null): array
    {
        $g = rla_get($id);
        if (!$g || $g['status'] !== 'unresolved') { return ['ok' => false, 'error' => 'Only unresolved access can be re-checked']; }
        $gate = instance_dispatch_allowed('rule_access_recheck');
        if (!$gate['ok']) { return ['ok' => false, 'error' => 'Nothing is dispatched from this instance now: ' . $gate['reason']]; }
        $r = $g['reversion_deployment_id'] ? rla_check_reversion($g) : rla_expire($g, $now ?? time());
        return ['ok' => true, 'error' => '', 'state' => $r];
    }

    /** One pass of the scheduler over grants that need attention. @return array<string,int> */
    function rla_step(?int $now = null): array
    {
        $now ??= time();
        $out = ['activated' => 0, 'active' => 0, 'reverting' => 0, 'revoked' => 0, 'unresolved' => 0, 'failed' => 0, 'cancelled' => 0];
        $ids = db()->query("SELECT id FROM rule_access_grants WHERE status IN ('scheduled','activating','active','reverting','unresolved') ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
        foreach ($ids as $id) {
            $g = rla_row((int)$id);
            if (!$g) { continue; }
            try {
                $state = rla_step_one($g, $now);
            } catch (Throwable $e) {
                error_log('rla_step #' . $id . ': ' . get_class($e) . ': ' . $e->getMessage());
                continue;
            }
            if (isset($out[$state])) { $out[$state]++; }
        }
        return $out;
    }

    function rla_step_one(array $g, int $now): string
    {
        $fwId = (int)$g['firewall_id'];
        switch ($g['status']) {
            case 'scheduled':
                if (!hash_equals((string)$g['approval_hash'], rla_binding($g))) {
                    policy_deployment_cancel((int)$g['activation_deployment_id']);
                    rla_update((int)$g['id'], ['status' => 'cancelled', 'detail' => 'Not activated: the record differs from what was approved']);
                    rla_audit($g, 'cancel', 'not activated: the record differs from what was approved', [], false);
                    return 'cancelled';
                }
                if ($now >= (int)$g['ends_epoch']) {
                    policy_deployment_cancel((int)$g['activation_deployment_id']);
                    rla_update((int)$g['id'], ['status' => 'cancelled', 'detail' => 'The window ended before activation; nothing was applied']);
                    rla_audit($g, 'cancel', 'window ended before activation; nothing applied');
                    return 'cancelled';
                }
                if ($now >= (int)$g['starts_epoch'] - RLA_LEAD_SECONDS && $g['activation_backup_requested_at'] === null && $now < (int)$g['starts_epoch']) {
                    policy_request_backup($fwId, 'Fresh backup before temporary access #' . $g['id']);
                    rla_update((int)$g['id'], ['activation_backup_requested_at' => date('Y-m-d H:i:s', $now)]);
                }
                if ($now < (int)$g['starts_epoch']) { return 'waiting'; }
                $x = policy_deployment_execute((int)$g['activation_deployment_id'], true);
                if (!$x['ok']) {
                    policy_deployment_cancel((int)$g['activation_deployment_id']);
                    rla_update((int)$g['id'], ['status' => 'activation_failed', 'detail' => mb_substr('Not activated: ' . ($x['error'] ?? 'refused'), 0, 500)]);
                    rla_audit($g, 'activation_failed', 'not activated: ' . ($x['error'] ?? 'refused'), [], false);
                    return 'failed';
                }
                rla_update((int)$g['id'], ['status' => 'activating', 'detail' => 'Activation started']);
                rla_audit($g, 'activating', 'activation started at ' . gmdate('Y-m-d H:i', $now) . ' UTC');
                return 'activated';
            case 'activating':
                return rla_check_activation($g);
            case 'active':
                if ($now >= (int)$g['ends_epoch'] - RLA_LEAD_SECONDS && $g['expiry_backup_requested_at'] === null && $now < (int)$g['ends_epoch']) {
                    policy_request_backup($fwId, 'Configuration read before the expiry of temporary access #' . $g['id']);
                    rla_update((int)$g['id'], ['expiry_backup_requested_at' => date('Y-m-d H:i:s', $now)]);
                }
                return $now >= (int)$g['ends_epoch'] ? rla_expire($g, $now) : 'active';
            case 'reverting':
                return rla_check_reversion($g);
            case 'unresolved':
                if ($g['reversion_deployment_id']) {
                    return rla_check_reversion($g);
                }
                if (in_array($g['unresolved_code'], ['offline', 'no_config_read'], true)) {
                    return rla_expire($g, $now);
                }
                return 'unresolved';
        }
        return 'waiting';
    }
}
