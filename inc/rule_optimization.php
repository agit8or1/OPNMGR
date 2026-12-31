<?php
/**
 * Rule analysis for one firewall, suppressions, and Preview Optimization (roadmap rules.analysis, rules.optimize).
 *
 * Loading: the newest readable configuration backup of a firewall in the user's customer scope (another customer's
 * firewall answers exactly like a missing one, 404), as an opnmgr-snapshot/1, analysed by inc/rule_analysis.php, with
 * backup history for how long rules have been disabled and usage for a window (inc/rule_usage.php).
 *
 * Proposals come only from structural findings (a rule proven to decide nothing, a duplicate, a rule a later rule does
 * the same for, a rule that matches nothing). Age and counters never make a proposal; counters that contradict a
 * proof (traffic on a rule proven dead) make its outcome uncertain. A proposal's traffic outcome is "unchanged" only
 * when the analysis proved it; everything else is "uncertain" and needs an explicit acknowledgement to be planned.
 *
 * Planning: the selected proposals become ONE draft plan in the existing policy pipeline (inc/policy/deploy.php): a
 * revision of the firewall's own optimisation template (policy_templates.managed_by = 'rule_optimization') holding one
 * filter_rule_edit "toggle" (disable) component per rule, and a deployment for that firewall. From there the pipeline is
 * unchanged: two-person approval when enabled (rule changes are high impact), lab-firewall gating, the anti-lockout
 * evaluation, a pre-change backup, read-back verification and automatic rollback. Deletion is a separate, later plan,
 * offered only for rules an earlier optimisation plan disabled successfully and that the newest backup shows disabled.
 * Consolidations and NAT findings are export only (the rule editor neither creates aliases nor edits NAT).
 */

require_once __DIR__ . '/rule_analysis.php';
require_once __DIR__ . '/rule_usage.php';
require_once __DIR__ . '/rules_editor.php';

if (!function_exists('rule_analysis_load')) {
    /**
     * @param array{window?:array{0:string,1:string}, history?:int} $opts
     * @return array{status:int, error:string, fw:?array, backup:?array, snapshot:?array, analysis:?array, usage:array, window:?array, nodes:int[]}
     */
    function rule_analysis_load(int $firewallId, array $opts = []): array
    {
        require_once __DIR__ . '/scope.php';
        require_once __DIR__ . '/config_drift.php';
        $out = ['status' => 404, 'error' => 'Firewall not found', 'fw' => null, 'backup' => null, 'snapshot' => null, 'analysis' => null,
                'usage' => [], 'window' => $opts['window'] ?? null, 'nodes' => []];
        $s = db()->prepare('SELECT id, hostname, customer_id, site_id, platform_family, platform_edition, platform_os_version, ha_peer_firewall_id FROM firewalls WHERE id = ?');
        $s->execute([$firewallId]);
        $fw = $s->fetch(PDO::FETCH_ASSOC);
        if (!$fw || !scope_can_firewall($firewallId)) {
            return $out;
        }
        $out['status'] = 200;
        $out['error'] = '';
        $out['fw'] = $fw;
        $row = drift_latest_backup($firewallId, 500);
        if ($row === null) {
            $out['error'] = 'No configuration backup with a readable file exists for this firewall yet.';
            return $out;
        }
        $loaded = drift_load_backup_xml((int)$row['id']);
        if (!$loaded['ok']) {
            $out['error'] = (string)$loaded['error'];
            return $out;
        }
        $snap = provider_snapshot_build($loaded['xml'], [
            'firewall_id' => (int)$fw['id'], 'hostname' => (string)$fw['hostname'], 'customer_id' => $fw['customer_id'] !== null ? (int)$fw['customer_id'] : null,
            'backup_id' => (int)$row['id'], 'backup_at' => (string)($row['uploaded_at'] ?: $row['created_at']),
            'platform_family' => $fw['platform_family'], 'platform_edition' => $fw['platform_edition'], 'platform_os_version' => $fw['platform_os_version'],
        ]);
        $out['backup'] = $row;
        $out['snapshot'] = $snap;
        if (empty($snap['ok'])) {
            $out['error'] = (string)($snap['error'] ?? 'The configuration could not be read');
            return $out;
        }
        // Usage for the window, per node of an HA pair (each node its own series).
        $nodes = [(int)$fw['id']];
        if (!empty($fw['ha_peer_firewall_id']) && scope_can_firewall((int)$fw['ha_peer_firewall_id'])) {
            $nodes[] = (int)$fw['ha_peer_firewall_id'];
        }
        $out['nodes'] = $nodes;
        $usageByNative = [];
        if ($out['window'] !== null) {
            $keys = [];
            $copies = rule_usage_superseded_copies((array)$snap['rules']['items']);
            foreach ((array)$snap['rules']['items'] as $r) {
                if (($k = rule_usage_key($r)) !== '') {
                    $keys[$k] = (string)$r['native_id'];
                }
            }
            $w = rule_usage_window_nodes($nodes, array_keys($keys), $out['window'][0], $out['window'][1]);
            foreach ($keys as $k => $native) {
                $usageByNative[$native] = ['key' => $k, 'current_copy_only' => isset($copies[$k]), 'combined' => $w['combined'][$k], 'node' => $w['nodes'][(int)$fw['id']][$k]];
            }
        }
        $out['usage'] = $usageByNative;
        $out['analysis'] = rule_analysis_run($snap, ['raw_xml' => $loaded['xml'], 'usage' => $usageByNative,
                                                    'disabled_since' => rule_analysis_disabled_since($firewallId, $snap, (int)$row['id'], (int)($opts['history'] ?? 40))]);
        rule_analysis_apply_suppressions($firewallId, $out['analysis']);
        return $out;
    }

    /**
     * For each rule disabled in the newest backup: the time of the oldest backup in an unbroken run of stored backups
     * (newest first, at most $max) in which it is disabled too. A lower bound: the rule may have been disabled earlier.
     * @return array<string, string> ra_rule_key() => 'Y-m-d H:i:s'
     */
    function rule_analysis_disabled_since(int $firewallId, array $snap, int $newestId, int $max = 40): array
    {
        $want = [];
        foreach ((array)$snap['rules']['items'] as $r) {
            if (empty($r['enabled']) && (string)$r['native_id'] !== '') {
                $want[ra_rule_key($r)] = true;
            }
        }
        if (!$want || $max < 1) {
            return [];
        }
        $q = db()->prepare('SELECT id, uploaded_at, created_at FROM backups WHERE firewall_id = ? AND storage_path IS NOT NULL
                             ORDER BY COALESCE(uploaded_at, created_at) DESC, id DESC LIMIT ' . (int)$max);
        $q->execute([$firewallId]);
        $since = [];
        $open = $want;
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $b) {
            if (!$open) {
                break;
            }
            $l = drift_load_backup_xml((int)$b['id']);
            if (!$l['ok']) {
                break;   // a gap in the history ends every run: no claim past it
            }
            $state = rule_analysis_enabled_states($l['xml']);
            foreach (array_keys($open) as $id) {
                if (($state[$id] ?? null) === false) {
                    $since[$id] = (string)($b['uploaded_at'] ?: $b['created_at']);
                } else {
                    unset($open[$id]);   // enabled or absent here: the run ends
                }
            }
        }
        return $since;
    }

    /** ra_rule_key() => enabled, read directly from a configuration (cheap; for history only). Rules that share a key: enabled if any is. */
    function rule_analysis_enabled_states(string $xml): array
    {
        $root = platform_parse_xml($xml);
        if ($root === null) {
            return [];
        }
        $out = [];
        foreach ($root->xpath('/opnsense/OPNsense/Firewall/Filter/rules/rule') ?: [] as $r) {
            $key = ra_rule_key(['section' => 'mvc', 'native_id' => (string)($r['uuid'] ?? '')]);
            $out[$key] = ($out[$key] ?? false) || platform_xml_bool01($r, 'enabled', true);
        }
        if (isset($root->filter)) {
            foreach ($root->filter->rule as $r) {
                $id = (string)($r['uuid'] ?? '') ?: (string)(platform_xml_text($r, 'tracker') ?? '');
                $key = ra_rule_key(['section' => 'legacy', 'native_id' => $id]);
                $out[$key] = ($out[$key] ?? false) || (!platform_xml_flag($r, 'disabled') && platform_xml_text($r, 'enabled', '1') !== '0');
            }
        }
        unset($out['mvc:'], $out['legacy:']);
        return $out;
    }

    // --- suppressions ------------------------------------------------------------------------------------------------

    /** Active suppressions (not withdrawn, not expired) of a firewall: finding id => row. */
    function rule_analysis_suppressions(int $firewallId, bool $activeOnly = true): array
    {
        $sql = 'SELECT * FROM rule_analysis_suppressions WHERE firewall_id = ?' . ($activeOnly ? ' AND withdrawn_at IS NULL AND expires_at >= CURDATE()' : '') . ' ORDER BY created_at DESC';
        $q = db()->prepare($sql);
        $q->execute([$firewallId]);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
            if ($activeOnly) {
                $out[(string)$r['finding_id']] = $r;
            } else {
                $out[] = $r;
            }
        }
        return $out;
    }

    /** Mark suppressed findings (they stay listed, marked, and are never proposed). */
    function rule_analysis_apply_suppressions(int $firewallId, array &$analysis): void
    {
        if (empty($analysis['ok'])) {
            return;
        }
        $sup = rule_analysis_suppressions($firewallId);
        foreach ($analysis['findings'] as $i => $f) {
            $analysis['findings'][$i]['suppressed'] = $sup[$f['id']] ?? null;
            if (isset($sup[$f['id']]) && $sup[$f['id']]['review_at'] <= date('Y-m-d')) {
                $analysis['findings'][$i]['suppression_review_due'] = true;
            }
        }
    }

    /**
     * Suppress a finding: owner, reason (at least 10 characters), review date (today or later), expiry (on or after the
     * review date, at most a year ahead). The finding must exist in the current analysis.
     * @return array{ok:bool, error:string, id:int}
     */
    function rule_analysis_suppress(int $firewallId, array $analysis, string $findingId, string $owner, string $reason, string $review, string $expires): array
    {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'id' => 0];
        $owner = trim($owner);
        $reason = trim($reason);
        $f = null;
        foreach ((array)($analysis['findings'] ?? []) as $x) {
            if (hash_equals((string)$x['id'], $findingId)) {
                $f = $x;
            }
        }
        if ($f === null) {
            return $fail('This finding is not in the current analysis');
        }
        if ($owner === '' || mb_strlen($owner) > 100 || preg_match('/[\x00-\x1f\x7f]/', $owner)) {
            return $fail('Name an owner (up to 100 printable characters)');
        }
        if (mb_strlen($reason) < 10 || mb_strlen($reason) > 500 || preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $reason)) {
            return $fail('Give a reason of 10 to 500 printable characters');
        }
        $d = fn(string $v) => ($x = DateTime::createFromFormat('!Y-m-d', $v)) && $x->format('Y-m-d') === $v ? $v : null;
        $rv = $d($review);
        $ex = $d($expires);
        $today = date('Y-m-d');
        if ($rv === null || $ex === null || $rv < $today || $ex < $rv || $ex > date('Y-m-d', strtotime('+366 days'))) {
            return $fail('The review date must be today or later, and the expiry on or after it and within a year');
        }
        db()->prepare('INSERT INTO rule_analysis_suppressions (firewall_id, finding_id, finding_type, owner, reason, review_at, expires_at, created_by) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$firewallId, $f['id'], $f['type'], $owner, $reason, $rv, $ex, policy_actor()]);
        $id = (int)db()->lastInsertId();
        audit_log('rules.analysis_suppress', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => "Rule analysis finding {$f['id']} ({$f['type']}) suppressed until {$ex}",
            'metadata' => ['suppression_id' => $id, 'owner' => $owner, 'review_at' => $rv, 'expires_at' => $ex]]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }

    function rule_analysis_unsuppress(int $firewallId, int $suppressionId): bool
    {
        $q = db()->prepare('UPDATE rule_analysis_suppressions SET withdrawn_at = NOW(), withdrawn_by = ? WHERE id = ? AND firewall_id = ? AND withdrawn_at IS NULL');
        $q->execute([policy_actor(), $suppressionId, $firewallId]);
        $ok = $q->rowCount() === 1;
        if ($ok) {
            audit_log('rules.analysis_suppress', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
                'message' => "Rule analysis suppression #{$suppressionId} withdrawn", 'metadata' => ['suppression_id' => $suppressionId, 'withdrawn' => true]]);
        }
        return $ok;
    }

    // --- proposals ---------------------------------------------------------------------------------------------------

    /**
     * Selectable proposals: one per structural finding that carries one and is not suppressed.
     * Each: id (the finding id), finding, rule, before, after, outcome (unchanged|uncertain), outcome_reason, exceptions,
     * depends_on (rules the proof relies on), usage (shown, never deciding).
     */
    function rule_optimization_proposals(array $analysis, array $usage = []): array
    {
        $out = [];
        foreach ((array)($analysis['findings'] ?? []) as $f) {
            $p = $f['proposal'] ?? null;
            if ($p === null || $p['kind'] !== 'disable' || !empty($f['suppressed'])) {
                continue;
            }
            $rule = $p['rule'];
            $outcome = $p['outcome'];
            $exceptions = array_values((array)$f['uncertainty']);
            $u = rule_usage_for_rule($usage, $rule);
            if ($u !== null && !empty($f['decides_nothing']) && ($u['combined']['hits_min'] ?? 0) > 0) {
                $outcome = 'uncertain';
                $exceptions[] = 'Counters show traffic on this rule although the analysis proves it decides nothing: the stored backup may not match the firewall. Re-check before planning.';
            }
            if ($f['type'] === 'shadowed_conflict') {
                $exceptions[] = "This rule's own outcome ({$rule['action']}) never takes effect today; disabling it records that. If the covering rule is the mistake, fix that rule instead.";
            }
            $out[$f['id']] = [
                'id' => $f['id'], 'finding' => $f, 'rule' => $rule,
                'before' => ['enabled' => true, 'action' => $rule['action'], 'position' => $rule['label']],
                'after' => ['enabled' => false],
                'outcome' => $outcome,
                'outcome_text' => $outcome === 'unchanged' ? 'No traffic verdict changes (proven by the analysis).' : 'Traffic verdicts may change: ' . $p['reason'],
                'exceptions' => $exceptions,
                'depends_on' => array_map(fn($c) => $c['section'] . ':' . $c['native_id'], (array)$f['covering']),
                'usage' => $u,
            ];
        }
        return $out;
    }

    /**
     * Check a selection: every id is a current proposal; no selected rule is a rule another selected proposal relies on
     * (disabling both could change verdicts); uncertain outcomes need the acknowledgement. Returns errors.
     * @param string[] $ids
     */
    function rule_optimization_check_selection(array $proposals, array $ids, bool $ackUncertain): array
    {
        $errors = [];
        $ids = array_values(array_unique(array_filter($ids, 'is_string')));
        if (!$ids) {
            return ['Select at least one proposal'];
        }
        if (count($ids) > 100) {
            return ['Select at most 100 proposals per plan'];
        }
        $selectedRules = [];
        foreach ($ids as $id) {
            if (!isset($proposals[$id])) {
                $errors[] = "Proposal {$id} is not in the current analysis (the backup changed, or it was suppressed); analyse again";
                continue;
            }
            $selectedRules[$proposals[$id]['rule']['section'] . ':' . $proposals[$id]['rule']['native_id']] = $id;
        }
        foreach ($ids as $id) {
            if (!isset($proposals[$id])) {
                continue;
            }
            foreach ($proposals[$id]['depends_on'] as $dep) {
                if (isset($selectedRules[$dep])) {
                    $errors[] = "Proposal for {$proposals[$id]['rule']['label']} relies on {$proposals[$selectedRules[$dep]]['rule']['label']}, which is also selected; "
                        . 'disabling both could change verdicts. Plan them separately.';
                }
            }
            if ($proposals[$id]['outcome'] !== 'unchanged' && !$ackUncertain) {
                $errors[] = "The outcome for {$proposals[$id]['rule']['label']} is uncertain; confirm that you accept an uncertain outcome to plan it";
            }
        }
        return array_values(array_unique($errors));
    }

    /**
     * Estimated reduction, with its denominator, and the recovery plan.
     * @param array<string, array> $selected proposals
     */
    function rule_optimization_summary(array $analysis, array $selected): array
    {
        $enabled = (int)($analysis['stats']['enabled'] ?? 0);
        $n = count($selected);
        $perIface = [];
        foreach ($selected as $p) {
            $k = $p['rule']['category'] === 'floating' ? 'floating' : implode(',', $p['rule']['interfaces']);
            $perIface[$k] = ($perIface[$k] ?? 0) + 1;
        }
        $unchanged = count(array_filter($selected, fn($p) => $p['outcome'] === 'unchanged'));
        return [
            'reduction' => ['rules' => $n, 'of_enabled' => $enabled, 'percent' => $enabled ? round(100 * $n / $enabled, 1) : 0.0, 'per_group' => $perIface,
                            'text' => "{$n} of {$enabled} enabled filter rules (" . ($enabled ? round(100 * $n / $enabled, 1) : 0) . '%) in the analysed backup would be disabled.'],
            'outcomes' => ['unchanged' => $unchanged, 'uncertain' => $n - $unchanged],
            'recovery' => [
                'Before applying, the deployment takes a configuration backup; the apply is verified by reading the configuration back, and a failed apply is rolled back automatically.',
                'The rules stay in the configuration, disabled. To undo after a successful apply, enable each rule again from the rule editor, which plans the reverse change through the same approval.',
                'Deleting a disabled rule is a separate, later plan with its own approval, offered only for rules this plan disabled successfully.',
            ],
        ];
    }

    /** The firewall's own optimisation template. */
    function rule_optimization_template(array $fw): int
    {
        $name = 'Rule optimisation: firewall #' . (int)$fw['id'];
        $q = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'rule_optimization' AND name = ?");
        $q->execute([$name]);
        $tid = (int)$q->fetchColumn();
        if (!$tid) {
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'rule_optimization')")
                ->execute([$name, 'Rules disabled or deleted on ' . $fw['hostname'] . ' from rule analysis proposals; not edited here.', policy_actor()]);
            $tid = (int)db()->lastInsertId();
        }
        return $tid;
    }

    /**
     * Rules that an earlier optimisation plan disabled successfully (its deployment target succeeded) and that the
     * newest backup shows disabled: the only rules a deletion plan may name.
     * @return array<string, array{ref:string, section:string, native_id:string, description:string, plan_id:int}>
     */
    function rule_optimization_delete_candidates(int $firewallId, array $snap): array
    {
        $disabled = [];
        foreach ((array)$snap['rules']['items'] as $r) {
            if (empty($r['enabled']) && ra_editor_ref($r) !== '') {
                $disabled[$r['section'] . ':' . $r['native_id']] = $r;
            }
        }
        if (!$disabled) {
            return [];
        }
        $q = db()->prepare("SELECT p.id, p.rules_json FROM rule_optimization_plans p
                              JOIN policy_deployment_targets t ON t.deployment_id = p.deployment_id AND t.firewall_id = p.firewall_id
                             WHERE p.firewall_id = ? AND p.kind = 'disable' AND t.status = 'succeeded'");
        $q->execute([$firewallId]);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $p) {
            foreach ((array)json_decode((string)$p['rules_json'], true) as $r) {
                $k = ($r['section'] ?? '') . ':' . ($r['native_id'] ?? '');
                if (isset($disabled[$k])) {
                    $d = $disabled[$k];
                    $out[$k] = ['ref' => ra_editor_ref($d), 'section' => (string)$d['section'], 'native_id' => (string)$d['native_id'],
                                'description' => (string)($d['description'] ?? ''), 'plan_id' => (int)$p['id']];
                }
            }
        }
        return $out;
    }

    /**
     * Route a selection into the policy pipeline as one draft plan.
     *
     * kind 'disable': $ids are proposal (finding) ids; the analysis is run again on the configuration the planner uses
     * (the newest validated backup), so a proposal planned is a proposal that still holds.
     * kind 'delete': $ids are delete candidate keys (section:native_id) from rule_optimization_delete_candidates().
     * @return array{ok:bool, errors:string[], warnings:string[], deployment_id:int, plan_id:int, summary:?array, changes:array}
     */
    function rule_optimization_plan(array $fw, string $kind, array $ids, bool $ackUncertain = false): array
    {
        $res = ['ok' => false, 'errors' => [], 'warnings' => [], 'deployment_id' => 0, 'plan_id' => 0, 'summary' => null, 'changes' => []];
        $fid = (int)$fw['id'];
        $err = null;
        $backup = null;
        $root = rules_editor_root($fw, $err, $backup);
        if ($root === null) {
            $res['errors'][] = (string)$err;
            return $res;
        }
        $xml = $root->ownerDocument->saveXML();
        $snap = provider_snapshot_build($xml, ['firewall_id' => $fid, 'backup_id' => (int)$backup['id']]);
        $analysis = rule_analysis_run($snap, ['raw_xml' => $xml]);
        if (!$analysis['ok']) {
            $res['errors'][] = $analysis['error'];
            return $res;
        }
        rule_analysis_apply_suppressions($fid, $analysis);
        $targets = [];   // [ref, section, native_id, description, finding id, type, outcome]
        if ($kind === 'disable') {
            $proposals = rule_optimization_proposals($analysis);
            $errs = rule_optimization_check_selection($proposals, $ids, $ackUncertain);
            if ($errs) {
                $res['errors'] = $errs;
                return $res;
            }
            $selected = array_intersect_key($proposals, array_flip($ids));
            $res['summary'] = rule_optimization_summary($analysis, $selected);
            foreach ($selected as $p) {
                $targets[] = ['ref' => $p['rule']['ref'], 'section' => $p['rule']['section'], 'native_id' => $p['rule']['native_id'],
                              'description' => $p['rule']['description'], 'finding_id' => $p['id'], 'finding_type' => $p['finding']['type'],
                              'outcome' => $p['outcome']];
            }
        } elseif ($kind === 'delete') {
            $cands = rule_optimization_delete_candidates($fid, $snap);
            $ids = array_values(array_unique(array_filter($ids, 'is_string')));
            if (!$ids) {
                $res['errors'][] = 'Select at least one disabled rule';
                return $res;
            }
            foreach ($ids as $k) {
                if (!isset($cands[$k])) {
                    $res['errors'][] = "Rule {$k} cannot be deleted here: only rules an earlier optimisation plan disabled successfully, and that are still disabled, can be";
                    continue;
                }
                $c = $cands[$k];
                $targets[] = ['ref' => $c['ref'], 'section' => $c['section'], 'native_id' => $c['native_id'], 'description' => $c['description'],
                              'finding_id' => '', 'finding_type' => 'disabled_by_plan_' . $c['plan_id'], 'outcome' => 'unchanged'];
            }
            if ($res['errors']) {
                return $res;
            }
            $res['summary'] = ['reduction' => ['rules' => count($targets), 'text' => count($targets) . ' disabled rule(s) would be removed from the configuration.'],
                               'outcomes' => ['unchanged' => count($targets), 'uncertain' => 0],
                               'recovery' => ['Before applying, the deployment takes a configuration backup; a failed apply is rolled back automatically.',
                                              'A deleted rule can be restored from that pre-change backup or added again in the rule editor.']];
        } else {
            $res['errors'][] = 'Unknown plan kind';
            return $res;
        }
        // Components: one filter_rule_edit per rule, with the fingerprint of the rule in the configuration being planned.
        $components = [];
        $op = $kind === 'disable' ? 'toggle' : 'delete';
        foreach ($targets as $i => $t) {
            $found = policy_rule_edit_find($root, $t['section'], $t['ref']);
            if ($found['node'] === null) {
                $res['errors'][] = "Rule {$t['ref']} is not (or not uniquely) in the newest validated backup";
                continue;
            }
            $cur = policy_rule_edit_read($found['node'], $t['section']);
            if ($cur['managed']) {
                $res['errors'][] = "Rule '{$cur['description']}' is managed by an OPNManager template; change the template instead";
                continue;
            }
            $components[] = ['key' => 'opt_' . ($i + 1), 'type' => 'filter_rule_edit', 'firewall_id' => $fid, 'operation' => $op, 'section' => $t['section'],
                             'rule_ref' => $t['ref'], 'fingerprint' => policy_rule_edit_fingerprint($found['node'], $t['section'], $op),
                             'previous_description' => (string)$cur['description'], 'enabled' => false, 'rule' => [], 'placement' => []];
        }
        if ($res['errors']) {
            return $res;
        }
        // Dry run on a copy of the configuration: the planner's own errors and blockers (anti-lockout) refuse the plan.
        $copy = policy_dom_load($xml);
        $objs = [];
        $oerr = [];
        foreach ($components as $c) {
            $objs = array_merge($objs, policy_rule_edit_objects($c, ['firewall_id' => $fid], $oerr, 'Proposal'));
        }
        $plan = ['errors' => $oerr, 'blockers' => [], 'warnings' => [], 'changes' => [], 'managed' => []];
        if ($copy !== null && !$oerr) {
            policy_plan_rule_edit($copy, $copy->documentElement, $objs, $plan, ['firewall_id' => $fid, 'manager_ips' => policy_manager_ips()]);
        }
        $res['changes'] = array_values(array_filter($plan['changes'], fn($ch) => $ch['op'] !== 'unchanged'));
        $res['warnings'] = $plan['warnings'];
        $res['errors'] = array_values(array_unique(array_merge($plan['errors'], $plan['blockers'])));
        if ($res['errors'] || $copy === null) {
            $res['errors'] = $res['errors'] ?: ['The configuration could not be read'];
            rule_optimization_audit($fw, $kind, false, $targets, 0, $res['errors']);
            return $res;
        }
        try {
            $tid = rule_optimization_template($fw);
            $content = ['variables' => [], 'components' => $components];
            $draft = policy_revision_create_draft($tid, $content);
            if (!$draft['ok'] && !empty($draft['id'])) {
                db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
                $draft = policy_revision_create_draft($tid, $content);
            }
            if (!$draft['ok']) {
                $res['errors'][] = (string)($draft['error'] ?? 'The revision could not be created');
                return $res;
            }
            $pub = policy_revision_publish((int)$draft['id']);
            if (!$pub['ok']) {
                $res['errors'] = $pub['errors'];
                return $res;
            }
            $dep = policy_deployment_create((int)$draft['id'], [$fid], 'Rule optimisation: ' . $kind . ' ' . count($targets) . ' rule(s)');
            if (!$dep['ok']) {
                $res['errors'][] = $dep['error'];
                return $res;
            }
            db()->prepare('INSERT INTO rule_optimization_plans (firewall_id, kind, backup_id, revision_id, deployment_id, rules_json, summary_json, created_by) VALUES (?,?,?,?,?,?,?,?)')
                ->execute([$fid, $kind, (int)$backup['id'], (int)$draft['id'], (int)$dep['id'], json_encode($targets), json_encode($res['summary']), policy_actor()]);
            $res['plan_id'] = (int)db()->lastInsertId();
            $res['deployment_id'] = (int)$dep['id'];
            $res['ok'] = true;
        } catch (Throwable $e) {
            error_log('rule_optimization_plan: ' . get_class($e));
            $res['errors'][] = 'The plan could not be saved';
        }
        rule_optimization_audit($fw, $kind, $res['ok'], $targets, $res['deployment_id'], $res['errors']);
        return $res;
    }

    function rule_optimization_audit(array $fw, string $kind, bool $ok, array $targets, int $depId, array $errors): void
    {
        audit_log('policy.rule_optimization', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'firewall_id' => (int)$fw['id'], 'success' => $ok,
            'message' => "Rule optimisation ({$kind}, " . count($targets) . " rule(s)) on {$fw['hostname']}: " . ($ok ? "planned as deployment #{$depId}" : 'not planned'),
            'metadata' => ['kind' => $kind, 'rules' => array_map(fn($t) => ['ref' => $t['ref'], 'section' => $t['section'], 'finding' => $t['finding_type'],
                                                                            'outcome' => $t['outcome']], array_slice($targets, 0, 100)),
                           'deployment_id' => $depId, 'errors' => array_slice($errors, 0, 10)]]);
    }

    /** Earlier optimisation plans of a firewall with their deployment status. */
    function rule_optimization_history(int $firewallId, int $limit = 20): array
    {
        $q = db()->prepare('SELECT p.*, t.status AS target_status FROM rule_optimization_plans p
                              LEFT JOIN policy_deployment_targets t ON t.deployment_id = p.deployment_id AND t.firewall_id = p.firewall_id
                             WHERE p.firewall_id = ? ORDER BY p.created_at DESC, p.id DESC LIMIT ' . max(1, min(100, $limit)));
        $q->execute([$firewallId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    // --- export ------------------------------------------------------------------------------------------------------

    function rule_analysis_csv_cell($v): string
    {
        $s = (string)$v;
        if ($s !== '' && in_array($s[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
            $s = "'" . $s;
        }
        return '"' . str_replace('"', '""', $s) . '"';
    }

    /** Findings as CSV (export-only proposals included: consolidations and NAT). */
    function rule_analysis_csv(array $analysis): string
    {
        $rows = [['finding', 'type', 'severity', 'confidence', 'title', 'rules', 'covering rules', 'objects', 'summary', 'proof', 'uncertainty', 'proposal', 'outcome', 'suppressed']];
        foreach ((array)$analysis['findings'] as $f) {
            $rows[] = [$f['id'], $f['type'], $f['severity'], $f['confidence'], $f['title'],
                       implode('; ', array_map(fn($r) => $r['label'] . ' [' . $r['ref'] . ']', $f['rules'])),
                       implode('; ', array_map(fn($r) => $r['label'] . ' [' . $r['ref'] . ']', $f['covering'])),
                       implode('; ', $f['objects']), $f['summary'],
                       implode('; ', array_map(fn($p) => "{$p['field']}: {$p['covered']} / {$p['covering']} ({$p['relation']})", $f['proof'])),
                       implode(' ', $f['uncertainty']),
                       $f['proposal'] ? $f['proposal']['kind'] : ($f['type'] === 'consolidation' ? 'export only: merge with an alias' : ''),
                       $f['proposal']['outcome'] ?? '', empty($f['suppressed']) ? '' : 'until ' . $f['suppressed']['expires_at']];
        }
        return implode("\r\n", array_map(fn($r) => implode(',', array_map('rule_analysis_csv_cell', $r)), $rows)) . "\r\n";
    }
}
