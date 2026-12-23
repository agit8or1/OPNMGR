<?php
/**
 * Firewall rule editor (roadmap policy.rules_editor): add, edit, enable/disable, delete and move OPNsense and pfSense filter rules
 * from the rule viewer, through the policy pipeline.
 *
 * Nothing here writes to a firewall. A change is validated against the firewall's newest validated configuration
 * backup by running the planner (inc/policy/render_rules_edit.php) on a copy of it, shown as a before/after preview,
 * and on request saved as a new revision of the firewall's own rule-editor template (policy_templates.managed_by =
 * 'rules_editor') with ONE filter_rule_edit component, plus a deployment for that firewall only. From there it follows
 * the policy pipeline unchanged: approval (two-person approval when enabled: rule changes are high impact), apply only
 * on firewalls listed in policy_apply_lab_firewall_ids whose agent keeps the recovery timer alive, a pre-change backup,
 * read-back verification and automatic rollback.
 *
 * pfSense (3.140.0): the <filter> section, rules by tracker (new rules get one; pfSense keeps no XML attributes).
 * Refused: rules managed by an OPNManager template, a rule that changed
 * since the form was opened, values that do not exist in the configuration, and any change that could block the
 * manager's management path (policy_manager_source_ips).
 */

require_once __DIR__ . '/policy/policy.php';
require_once __DIR__ . '/platform/platform.php';
require_once __DIR__ . '/audit.php';

if (!function_exists('rules_editor_root')) {
    /** The configuration root of the newest validated backup of an OPNsense or pfSense firewall, or null with an error. */
    function rules_editor_root(array $fw, ?string &$error = null, ?array &$backup = null): ?DOMElement
    {
        $family = platform_adapter($fw)->family();
        if (!in_array($family, ['opnsense', 'pfsense'], true)) {
            $error = 'Editing firewall rules is available on verified OPNsense and pfSense firewalls only';
            return null;
        }
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok']) {
            $error = 'No usable configuration backup: ' . $base['error'];
            return null;
        }
        $doc = policy_dom_load($base['xml']);
        if (!$doc || $doc->documentElement->nodeName !== $family) {
            $error = 'The newest backup is not ' . ($family === 'pfsense' ? 'a pfSense' : 'an OPNsense') . ' configuration';
            return null;
        }
        $backup = $base['backup'];
        return $doc->documentElement;
    }

    /** Which sections the configuration has: ['mvc' => bool, 'legacy' => bool]. */
    function rules_editor_sections(DOMElement $root): array
    {
        return ['mvc' => policy_rule_edit_container($root, 'mvc') !== null, 'legacy' => policy_rule_edit_container($root, 'legacy') !== null];
    }

    /**
     * One rule as the form shows it, or null: values, group, position, fingerprint of the whole rule (the form's guard),
     * whether OPNManager manages it, and the other rules of its group (placement anchors).
     */
    function rules_editor_rule(DOMElement $root, string $section, string $ref): ?array
    {
        if (!in_array($section, ['mvc', 'legacy'], true) || !policy_rule_edit_ref_ok($section, $ref)) {
            return null;
        }
        $f = policy_rule_edit_find($root, $section, $ref);
        if ($f['node'] === null) {
            return null;
        }
        $v = policy_rule_edit_read($f['node'], $section);
        return ['section' => $section, 'ref' => $ref, 'values' => $v, 'display' => policy_rule_edit_display($v),
                'position' => policy_rule_edit_position_text($root, $section, $f['node']),
                'fingerprint' => policy_rule_edit_fingerprint($f['node'], $section, 'move'),
                'anchors' => rules_editor_anchors($root, $section, $v['group'], $ref)];
    }

    /** The rules of a group other than $except, as [ref => label], for "before"/"after" placements. */
    function rules_editor_anchors(DOMElement $root, string $section, string $group, string $except = ''): array
    {
        $out = [];
        foreach (policy_rule_edit_group_rules($root, $section, $group) as $i => $r) {
            if ($r['ref'] === '' || $r['ref'] === $except) { continue; }
            $v = policy_rule_edit_read($r['node'], $section);
            $out[$r['ref']] = '#' . ($i + 1) . ' ' . $v['action'] . ' ' . ($v['description'] !== '' ? $v['description'] : policy_rule_edit_ep_text($v['source']) . ' to ' . policy_rule_edit_ep_text($v['destination']));
        }
        return $out;
    }

    /** Interfaces a rule may name: [key => label]. */
    function rules_editor_interfaces(DOMElement $root): array
    {
        $env = policy_rule_edit_env($root);
        $out = [];
        foreach ($env['interfaces'] as $k => $i) { $out[$k] = $i['descr'] !== '' ? $i['descr'] : strtoupper($k); }
        foreach (array_keys($env['groups']) as $k) { $out[$k] = $k . ' (group)'; }
        foreach (array_keys($env['builtin']) as $k) { $out[$k] = ['enc0' => 'IPsec', 'openvpn' => 'OpenVPN', 'wireguard' => 'WireGuard'][$k] ?? $k; }
        return $out;
    }

    /** Form input to rule values (the shape policy_rule_edit_values() normalises). */
    function rules_editor_input(array $in): array
    {
        $s = fn(string $k, int $max = 255) => is_string($in[$k] ?? null) ? mb_substr(trim($in[$k]), 0, $max) : '';
        $ifs = array_values(array_filter(array_map(fn($i) => is_string($i) ? trim($i) : '', (array)($in['interfaces'] ?? [])), fn($i) => $i !== ''));
        return ['enabled' => !empty($in['enabled']), 'action' => $s('rule_action', 16), 'interfaces' => array_slice($ifs, 0, 32),
                'floating' => !empty($in['floating']), 'quick' => !empty($in['quick']), 'direction' => $s('direction', 8),
                'ipprotocol' => $s('ipprotocol', 8), 'protocol' => $s('protocol', 16),
                'source' => ['net' => $s('source', 200) === '' ? 'any' : $s('source', 200), 'not' => !empty($in['source_not']), 'port' => $s('source_port', 64)],
                'destination' => ['net' => $s('destination', 200) === '' ? 'any' : $s('destination', 200), 'not' => !empty($in['destination_not']),
                                  'port' => $s('destination_port', 64)],
                'log' => !empty($in['log']), 'description' => is_string($in['description'] ?? null) ? mb_substr($in['description'], 0, 300) : ''];
    }

    /** "top", "bottom", "before:REF", "after:REF" to a placement, or null. */
    function rules_editor_placement(string $p): ?array
    {
        if (in_array($p, ['top', 'bottom'], true)) { return ['at' => $p, 'anchor' => '']; }
        if (preg_match('/^(before|after):(.{1,80})$/', $p, $m)) { return ['at' => $m[1], 'anchor' => $m[2]]; }
        return null;
    }

    /** A random version-4 uuid for a new rule (never a version-5 uuid, which OPNManager's templates use). */
    function rules_editor_new_uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20, 12);
    }

    /**
     * A tracker for a new pfSense rule (3.140.0): pfSense's own form uses the time, so this does too, moved on past any
     * tracker the configuration already holds (rules and NAT rules share the label space).
     */
    function rules_editor_new_tracker(DOMElement $root): string
    {
        $used = [];
        foreach ((new DOMXPath($root->ownerDocument))->query('//tracker') ?: [] as $t) { $used[trim($t->textContent)] = true; }
        $t = time();
        while (isset($used[(string)$t])) { $t++; }
        return (string)$t;
    }

    /**
     * Validate a change against the newest backup by running the planner on a copy of it.
     *
     * $req: op (add|edit|toggle|delete|move), section, ref (not for add), fingerprint (the form's guard, not for add),
     *       and the form fields (rule values, placement, enabled for a toggle).
     * @return array{ok:bool, errors:string[], warnings:string[], changes:array, component:?array, rule:?array}
     */
    function rules_editor_validate(array $fw, array $req): array
    {
        $r = ['ok' => false, 'errors' => [], 'warnings' => [], 'changes' => [], 'component' => null, 'rule' => null];
        $root = rules_editor_root($fw, $err);
        if ($root === null) {
            $r['errors'][] = (string)$err;
            return $r;
        }
        $op = (string)($req['op'] ?? '');
        $section = (string)($req['section'] ?? '');
        if (!in_array($op, policy_rule_edit_ops(), true)) {
            $r['errors'][] = 'Unknown operation';
            return $r;
        }
        if (!in_array($section, ['mvc', 'legacy'], true) || !rules_editor_sections($root)[$section]) {
            $r['errors'][] = 'This firewall\'s configuration has no such rule section';
            return $r;
        }
        $ref = (string)($req['ref'] ?? '');
        $fingerprint = '';
        $prev = '';
        if ($op === 'add') {
            $ref = $root->nodeName === 'pfsense' ? 'tracker:' . rules_editor_new_tracker($root) : rules_editor_new_uuid();
        } else {
            $rule = rules_editor_rule($root, $section, $ref);
            if ($rule === null) {
                $r['errors'][] = 'This rule is not in the newest configuration backup of this firewall';
                return $r;
            }
            $r['rule'] = $rule;
            if ($rule['values']['managed']) {
                $r['errors'][] = 'This rule is managed by an OPNManager template; change the template instead';
                return $r;
            }
            if (!hash_equals($rule['fingerprint'], (string)($req['fingerprint'] ?? ''))) {
                $r['errors'][] = 'The rule changed in a newer backup since this page was opened; open it again';
                return $r;
            }
            $fingerprint = policy_rule_edit_fingerprint(policy_rule_edit_find($root, $section, $ref)['node'], $section, $op);
            $prev = $rule['values']['description'];
        }
        $c = ['key' => 'rule_' . $op, 'type' => 'filter_rule_edit', 'firewall_id' => (int)$fw['id'], 'operation' => $op, 'section' => $section,
              'rule_ref' => $ref, 'fingerprint' => $fingerprint, 'previous_description' => $prev, 'enabled' => true, 'rule' => [], 'placement' => []];
        if (in_array($op, ['add', 'edit'], true)) {
            $c['rule'] = rules_editor_input($req);
        }
        if ($op === 'toggle') {
            $c['enabled'] = !empty($req['enabled']);
        }
        if (in_array($op, ['add', 'move'], true)) {
            $p = rules_editor_placement((string)($req['placement'] ?? ''));
            if ($p === null) {
                $r['errors'][] = 'Choose where the rule goes';
                return $r;
            }
            $c['placement'] = $p;
        }
        $errors = [];
        $objs = policy_rule_edit_objects($c, ['firewall_id' => (int)$fw['id']], $errors, 'The change');
        if ($errors) {
            $r['errors'] = $errors;
            return $r;
        }
        $plan = ['errors' => [], 'blockers' => [], 'warnings' => [], 'changes' => [], 'managed' => []];
        policy_plan_rule_edit($root->ownerDocument, $root, $objs, $plan, ['firewall_id' => (int)$fw['id'], 'manager_ips' => policy_manager_ips()]);
        $r['errors'] = array_values(array_unique(array_merge($plan['errors'], $plan['blockers'])));
        $r['warnings'] = $plan['warnings'];
        $r['changes'] = array_values(array_filter($plan['changes'], fn($ch) => $ch['op'] !== 'unchanged'));
        if (!$r['errors'] && !$r['changes']) {
            $r['errors'][] = 'Nothing was changed';
        }
        $r['component'] = $c;
        $r['ok'] = !$r['errors'];
        return $r;
    }

    /** The firewall's own rule-editor template. */
    function rules_editor_template(array $fw): int
    {
        $name = 'Firewall rule edits: firewall #' . (int)$fw['id'];
        $q = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'rules_editor' AND name = ?");
        $q->execute([$name]);
        $tid = (int)$q->fetchColumn();
        if (!$tid) {
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'rules_editor')")
                ->execute([$name, 'Changes to filter rules on ' . $fw['hostname'] . ', made from the firewall rule viewer; not edited here.', policy_actor()]);
            $tid = (int)db()->lastInsertId();
        }
        return $tid;
    }

    /**
     * Plan a change: a revision of the firewall's rule-editor template and a deployment for that firewall.
     * @return array{ok:bool, errors:string[], revision_id:int, deployment_id:int, changes:array, warnings:string[]}
     */
    function rules_editor_plan(array $fw, array $req): array
    {
        $fail = fn(array $e, array $ch = [], array $w = []) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0, 'changes' => $ch, 'warnings' => $w];
        $val = rules_editor_validate($fw, $req);
        $op = (string)($req['op'] ?? '');
        if (!$val['ok']) {
            audit_log('policy.rules_edit', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'firewall_id' => (int)$fw['id'], 'success' => false,
                'message' => "Firewall rule change ({$op}) on {$fw['hostname']} refused", 'metadata' => ['operation' => $op, 'errors' => array_slice($val['errors'], 0, 10)]]);
            return $fail($val['errors'], $val['changes'], $val['warnings']);
        }
        $c = $val['component'];
        try {
            $tid = rules_editor_template($fw);
        } catch (Throwable $e) {
            error_log('rules_editor_plan: ' . get_class($e));
            return $fail(['The change could not be saved']);
        }
        $content = ['variables' => [], 'components' => [$c]];
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok'] && !empty($draft['id'])) {
            // A stale draft (an interrupted earlier change) is replaced: drafts of this template are never edited by hand.
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft($tid, $content);
        }
        $ident = $c['previous_description'] !== '' ? $c['previous_description'] : (string)($c['rule']['description'] ?? $c['rule_ref']);
        $r = $fail([$draft['error'] ?? 'The revision could not be created']);
        if ($draft['ok']) {
            $pub = policy_revision_publish((int)$draft['id']);
            if (!$pub['ok']) {
                $r = $fail($pub['errors']);
            } else {
                $dep = policy_deployment_create((int)$draft['id'], [(int)$fw['id']], "Firewall rule: {$op} {$ident}");
                $r = $dep['ok'] ? ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id'],
                                   'changes' => $val['changes'], 'warnings' => $val['warnings']]
                                : $fail([$dep['error']]);
            }
        }
        $fields = [];
        foreach ($val['changes'] as $ch) {
            foreach ($ch['fields'] as $f => $d) { $fields[$ch['identity'] . ':' . $f] = $d; }
        }
        audit_log('policy.rules_edit', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'firewall_id' => (int)$fw['id'], 'success' => $r['ok'],
            'message' => "Firewall rule change ({$op}) on {$fw['hostname']}: " . ($r['ok'] ? "planned as deployment #{$r['deployment_id']}" : 'not planned'),
            'metadata' => ['operation' => $op, 'section' => $c['section'], 'rule_ref' => $c['rule_ref'], 'changes' => policy_redact($fields),
                           'deployment_id' => $r['deployment_id']]]);
        return $r;
    }
}
