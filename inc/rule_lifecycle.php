<?php
/**
 * Rule lifecycle (Phase 2 item 10, docs/RULE_LIFECYCLE.md): ownership metadata for ordinary filter and NAT rules, and
 * the recertification queue. Temporary access is in inc/rule_access.php.
 *
 * Identity: a rule is keyed by firewall, kind and its native identity (OPNsense uuid; pfSense tracker, written
 * 'tracker:N'), never by its position. A rule without a stable identity (some legacy NAT rules) cannot carry metadata,
 * and the page says so.
 *
 * What a record holds: owner (a staff user who can see the firewall), justification, a source ticket reference (an
 * existing ClientSt0r ticket link of the same customer, or a free reference), the customer's authorisation note, approver,
 * review interval and due date, expiry, renewal, whether reminders raise incidents. History comes from three places:
 * edits of the record (rule_metadata_history, source user), planner deployments of the rule editor that touched the rule
 * (read from policy_deployments, never copied), and what later configuration backups showed (observed changed, missing,
 * back; source config_revision).
 *
 * A ticket never authorises a change, and none of this changes a firewall: a "remove" decision becomes a PLANNED rule
 * editor deployment that still needs approval and application through the policy pipeline. Reminders and escalations
 * go through the incident engine (inc/alerting.php): alert policy mutes are honoured and maintenance windows only delay
 * notifications; neither is permission to change anything.
 *
 * Last observed use comes from the rule usage counters (inc/rule_usage.php, rule_intel_last_use(), docs/RULE_ANALYSIS.md)
 * of the rule's own identity on this firewall; otherwise "no evidence". Nothing is inferred from the absence of evidence.
 *
 * Covered by tests/rule_lifecycle_test.php.
 *
 * @since 3.150.0
 */

require_once __DIR__ . '/rules_viewer.php';
require_once __DIR__ . '/rules_editor.php';
require_once __DIR__ . '/policy/policy.php';
require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/alerting.php';
require_once __DIR__ . '/alert_policy.php';
require_once __DIR__ . '/integrations/util.php';
require_once __DIR__ . '/instance_control.php';
require_once __DIR__ . '/rule_usage.php';

const RLC_KINDS = ['filter' => 'Filter rule', 'port_forward' => 'Port forward', 'outbound_nat' => 'Outbound NAT', 'one_to_one_nat' => '1:1 NAT'];
const RLC_SECTIONS = ['mvc' => 'current rules', 'legacy' => 'old rules section'];

if (!function_exists('rlc_setting')) {
    function rlc_setting(string $name, int $default, int $min, int $max): int
    {
        try {
            $q = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $q->execute([$name]);
            $v = $q->fetchColumn();
        } catch (Throwable $e) {
            $v = false;
        }
        $n = ($v === false || !is_numeric($v)) ? $default : (int)$v;
        return max($min, min($max, $n));
    }

    /** @return array{reminder_days:int, escalate_days:int, interval_days:int} */
    function rlc_recert_settings(): array
    {
        return ['reminder_days' => rlc_setting('rule_recert_reminder_days', 14, 0, 90),
                'escalate_days' => rlc_setting('rule_recert_escalate_days', 7, 0, 90),
                'interval_days' => rlc_setting('rule_recert_default_interval_days', 180, 7, 1095)];
    }

    /** The metadata key of a viewer row id: uuid as is, a digits-only pfSense tracker as tracker:N, '' when none. */
    function rlc_ref(string $id): string
    {
        $id = trim($id);
        if ($id === '') { return ''; }
        return ctype_digit($id) ? 'tracker:' . $id : $id;
    }

    function rlc_valid_ref(string $ref): bool
    {
        return preg_match('/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/', $ref) === 1
            || preg_match('/^tracker:\d{1,20}$/', $ref) === 1;
    }

    function rlc_actor(): string
    {
        return mb_substr(policy_actor(), 0, 64);
    }

    /**
     * Every rule of a rule viewer model that has a stable identity, keyed "kind|ref". OPNsense can hold one uuid in both
     * rule sections, as two rules: the current (MVC) copy has that key and the old one "kind|ref|legacy".
     * @return array<string, array{kind:string, ref:string, section:string, label:string, fingerprint:string, position:int, enabled:bool, managed:bool, interfaces:array, description:string}>
     */
    function rlc_inventory(array $view): array
    {
        $out = [];
        $add = function (string $kind, array $r) use (&$out): void {
            $ref = rlc_ref((string)($r['id'] ?? ''));
            if ($ref === '' || !rlc_valid_ref($ref)) { return; }
            $fpRow = $r;
            unset($fpRow['position'], $fpRow['sequence']);
            $desc = (string)($r['description'] ?? '');
            $label = $desc !== '' ? $desc : trim(($r['action'] ?? $kind) . ' ' . ($r['source']['text'] ?? '') . ' → ' . ($r['destination']['text'] ?? ''));
            $key = $kind . '|' . $ref;
            $section = (string)($r['section'] ?? 'legacy');
            if (isset($out[$key]) && $out[$key]['section'] !== $section) {
                if ($section === 'mvc') { $out[$key . '|legacy'] = $out[$key]; } else { $key .= '|legacy'; }
            }
            $out[$key] = ['kind' => $kind, 'ref' => $ref, 'section' => $section, 'label' => mb_substr($label, 0, 255),
                'fingerprint' => hash('sha256', (string)json_encode($fpRow)), 'position' => (int)($r['position'] ?? 0), 'enabled' => (bool)($r['enabled'] ?? true),
                'managed' => policy_parse_marker($desc) !== null, 'interfaces' => (array)($r['interfaces'] ?? []), 'description' => $desc];
        };
        foreach ($view['filter'] ?? [] as $r) { $add('filter', $r); }
        foreach ($view['nat']['port_forwards'] ?? [] as $r) { $add('port_forward', $r); }
        foreach ($view['nat']['outbound']['rules'] ?? [] as $r) { $add('outbound_nat', $r); }
        foreach ($view['nat']['one_to_one'] ?? [] as $r) { $add('one_to_one_nat', $r); }
        return $out;
    }

    /** One rule of an inventory; without a section, the current copy when a rule is in both sections. */
    function rlc_inventory_rule(array $inventory, string $kind, string $ref, ?string $section = null): ?array
    {
        foreach (['', '|legacy'] as $suffix) {
            $r = $inventory[$kind . '|' . $ref . $suffix] ?? null;
            if ($r !== null && ($section === null || $r['section'] === $section)) { return $r; }
        }
        return null;
    }

    /** Tells an OPNsense rule of the old section apart in a list ('' for the current section and for pfSense). */
    function rlc_section_note(array $m): string
    {
        return $m['section'] === 'legacy' && !str_starts_with((string)$m['rule_ref'], 'tracker:') ? ' (' . RLC_SECTIONS['legacy'] . ')' : '';
    }

    /** Whether an inventory holds this rule in both OPNsense sections. */
    function rlc_in_both_sections(array $inventory, string $kind, string $ref): bool
    {
        return isset($inventory[$kind . '|' . $ref . '|legacy']);
    }

    /** The newest readable backup of a firewall as an inventory. @return array{ok:bool, error:string, inventory:array, backup_id:int, backup_at:?string, view:array} */
    function rlc_load_inventory(int $firewallId): array
    {
        $view = rules_viewer_load($firewallId);
        if (empty($view['ok'])) {
            return ['ok' => false, 'error' => (string)($view['error'] ?? 'No readable configuration backup'), 'inventory' => [], 'backup_id' => 0, 'backup_at' => null, 'view' => $view];
        }
        return ['ok' => true, 'error' => '', 'inventory' => rlc_inventory($view), 'backup_id' => (int)$view['backup']['id'],
                'backup_at' => $view['backup_at'], 'view' => $view];
    }

    /** Firewall row (id, hostname, customer_id, platform_family, status, last_checkin) or null. */
    function rlc_firewall(int $firewallId): ?array
    {
        $q = db()->prepare('SELECT id, hostname, customer_id, platform_family, status, last_checkin FROM firewalls WHERE id = ?');
        $q->execute([$firewallId]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /**
     * An active staff account that may hold a role in this record: its role (and capability when given) and its customer
     * scope must cover the firewall. @return array{ok:bool, error:string, user:?array}
     */
    function rlc_staff_user(int $userId, int $firewallId, ?string $capability = null): array
    {
        $q = db()->prepare('SELECT id, username, role, is_active FROM users WHERE id = ?');
        $q->execute([$userId]);
        $u = $q->fetch(PDO::FETCH_ASSOC);
        if (!$u || (int)$u['is_active'] !== 1 || !opnmgr_is_staff_role($u['role'])) {
            return ['ok' => false, 'error' => 'Choose an active staff account', 'user' => null];
        }
        if ($capability !== null && !in_array($u['role'], opnmgr_permission_matrix()[$capability] ?? [], true)) {
            return ['ok' => false, 'error' => "{$u['username']} does not hold {$capability}", 'user' => null];
        }
        $ids = $u['role'] === 'admin' ? null : scope_customer_ids((int)$u['id']);
        if ($ids !== null) {
            $fw = rlc_firewall($firewallId);
            if (!$fw || $fw['customer_id'] === null || !in_array((int)$fw['customer_id'], $ids, true)) {
                return ['ok' => false, 'error' => "{$u['username']} cannot see this firewall (customer scope)", 'user' => null];
            }
        }
        return ['ok' => true, 'error' => '', 'user' => $u];
    }

    /** Staff accounts for owner / reviewer pickers (id => "username (role)"), optionally limited to a capability. */
    function rlc_staff_options(int $firewallId, ?string $capability = null): array
    {
        $out = [];
        foreach (db()->query("SELECT id FROM users WHERE is_active = 1 AND role IN ('admin','technician','readonly') ORDER BY username")->fetchAll(PDO::FETCH_COLUMN) as $id) {
            $r = rlc_staff_user((int)$id, $firewallId, $capability);
            if ($r['ok']) { $out[(int)$id] = $r['user']['username'] . ' (' . $r['user']['role'] . ')'; }
        }
        return $out;
    }

    /**
     * A ticket reference: an existing ClientSt0r ticket link (integration_ticket_links) of the firewall's customer or of
     * the firewall itself, or a free reference (id and an https URL). Evidence only; it never authorises anything.
     * @return array{ok:bool, error:string, link_id:?int, ref:?string, url:?string}
     */
    function rlc_ticket(array $in, int $firewallId): array
    {
        $none = ['ok' => true, 'error' => '', 'link_id' => null, 'ref' => null, 'url' => null];
        $linkId = (int)($in['ticket_link_id'] ?? 0);
        if ($linkId > 0) {
            $fw = rlc_firewall($firewallId);
            $q = db()->prepare('SELECT id, external_id, external_url, customer_id, firewall_id FROM integration_ticket_links WHERE id = ?');
            $q->execute([$linkId]);
            $t = $q->fetch(PDO::FETCH_ASSOC);
            $same = $t && (($t['firewall_id'] !== null && (int)$t['firewall_id'] === $firewallId)
                       || ($t['customer_id'] !== null && $fw && $fw['customer_id'] !== null && (int)$t['customer_id'] === (int)$fw['customer_id']));
            if (!$same) {
                return ['ok' => false, 'error' => 'That ticket is not linked to this firewall or its customer', 'link_id' => null, 'ref' => null, 'url' => null];
            }
            return ['ok' => true, 'error' => '', 'link_id' => (int)$t['id'], 'ref' => $t['external_id'] !== null ? mb_substr((string)$t['external_id'], 0, 64) : null,
                    'url' => $t['external_url'] !== null ? mb_substr((string)$t['external_url'], 0, 500) : null];
        }
        $ref = trim((string)($in['ticket_ref'] ?? ''));
        $url = trim((string)($in['ticket_url'] ?? ''));
        if ($ref === '' && $url === '') { return $none; }
        if ($ref !== '' && !preg_match('/^[A-Za-z0-9#._:\/-]{1,64}$/', $ref)) {
            return ['ok' => false, 'error' => 'A ticket reference is letters, digits and # . _ : / - (at most 64)', 'link_id' => null, 'ref' => null, 'url' => null];
        }
        if ($url !== '' && (strlen($url) > 500 || !preg_match('~^https://[A-Za-z0-9.-]+(:\d{1,5})?(/[^\s<>"\']*)?$~', $url))) {
            return ['ok' => false, 'error' => 'A ticket link must be an https:// address', 'link_id' => null, 'ref' => null, 'url' => null];
        }
        return ['ok' => true, 'error' => '', 'link_id' => null, 'ref' => $ref !== '' ? $ref : null, 'url' => $url !== '' ? $url : null];
    }

    /** ClientSt0r ticket links a record may point to (id => label), for the firewall and its customer. */
    function rlc_ticket_options(int $firewallId): array
    {
        $fw = rlc_firewall($firewallId);
        try {
            $q = db()->prepare('SELECT id, external_id, ticket_state FROM integration_ticket_links
                                 WHERE external_id IS NOT NULL AND (firewall_id = ? OR (customer_id IS NOT NULL AND customer_id = ?)) ORDER BY id DESC LIMIT 100');
            $q->execute([$firewallId, $fw['customer_id'] ?? -1]);
        } catch (Throwable $e) {
            return [];
        }
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $t) { $out[(int)$t['id']] = '#' . $t['external_id'] . ' (' . $t['ticket_state'] . ')'; }
        return $out;
    }

    function rlc_date(?string $v): ?string
    {
        $v = trim((string)$v);
        if ($v === '') { return null; }
        $d = DateTimeImmutable::createFromFormat('!Y-m-d', $v);
        return ($d && $d->format('Y-m-d') === $v) ? $v : '';
    }

    function rlc_history(int $metaId, int $firewallId, string $event, string $detail, string $source = 'user', ?int $backupId = null, ?int $deploymentId = null): void
    {
        db()->prepare('INSERT INTO rule_metadata_history (metadata_id, firewall_id, event, source, detail, backup_id, deployment_id, actor) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$metaId, $firewallId, mb_substr($event, 0, 32), $source, mb_substr($detail, 0, 1000), $backupId, $deploymentId, $source === 'user' ? rlc_actor() : 'system']);
    }

    /** One record, or null when it does not exist or is outside the signed-in user's customer scope. */
    function rlc_meta_get(int $id): ?array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $q = db()->prepare("SELECT m.*, f.hostname, f.customer_id AS fw_customer_id, f.platform_family,
                                   o.username AS owner_name, a.username AS approver_name
                              FROM rule_metadata m JOIN firewalls f ON f.id = m.firewall_id
                         LEFT JOIN users o ON o.id = m.owner_user_id LEFT JOIN users a ON a.id = m.approver_user_id
                             WHERE m.id = ? AND {$w}");
        $q->execute(array_merge([$id], $p));
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** The record of a rule; without a section, that of the current copy when both copies have one. */
    function rlc_meta_find(int $firewallId, string $kind, string $ref, ?string $section = null): ?array
    {
        $q = db()->prepare("SELECT id FROM rule_metadata WHERE firewall_id = ? AND rule_kind = ? AND rule_ref = ? AND section = COALESCE(?, section)
                             ORDER BY section = 'mvc' DESC LIMIT 1");
        $q->execute([$firewallId, $kind, $ref, $section]);
        $id = (int)$q->fetchColumn();
        return $id ? rlc_meta_get($id) : null;
    }

    /** Records of one firewall keyed "kind|ref|section" (scope-checked). */
    function rlc_meta_for_firewall(int $firewallId): array
    {
        if (!scope_can_firewall($firewallId)) { return []; }
        $q = db()->prepare('SELECT m.*, o.username AS owner_name, r.id AS review_id, r.due_on AS review_pending_due, r.delegated_to
                              FROM rule_metadata m LEFT JOIN users o ON o.id = m.owner_user_id
                         LEFT JOIN rule_reviews r ON r.open_key = m.id
                             WHERE m.firewall_id = ? AND m.status <> "archived"');
        $q->execute([$firewallId]);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $m) { $out[$m['rule_kind'] . '|' . $m['rule_ref'] . '|' . $m['section']] = $m; }
        return $out;
    }

    /**
     * The register: records in scope, optionally for one customer or firewall, with review state.
     * @param array{customer_id?:int, firewall_id?:int, due?:bool} $f
     */
    function rlc_register(array $f = [], int $limit = 500): array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $where = ["m.status <> 'archived'", $w];
        if (!empty($f['customer_id'])) { $where[] = 'f.customer_id = ?'; $p[] = (int)$f['customer_id']; }
        if (!empty($f['firewall_id'])) { $where[] = 'm.firewall_id = ?'; $p[] = (int)$f['firewall_id']; }
        $q = db()->prepare('SELECT m.*, f.hostname, f.customer_id AS fw_customer_id, c.name AS customer_name, o.username AS owner_name,
                                   a.username AS approver_name, r.id AS review_id, r.due_on AS review_pending_due
                              FROM rule_metadata m JOIN firewalls f ON f.id = m.firewall_id
                         LEFT JOIN customers c ON c.id = f.customer_id
                         LEFT JOIN users o ON o.id = m.owner_user_id LEFT JOIN users a ON a.id = m.approver_user_id
                         LEFT JOIN rule_reviews r ON r.open_key = m.id
                             WHERE ' . implode(' AND ', $where) . ' ORDER BY (m.review_due_on IS NULL), m.review_due_on, f.hostname, m.id LIMIT ' . max(1, min(5000, $limit)));
        $q->execute($p);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /** A staff account id from a form field: [id or null, error or '']; $required refuses an empty field. */
    function rlc_input_user(array $in, string $field, int $firewallId, string $label, bool $required): array
    {
        $id = (int)($in[$field] ?? 0);
        if ($id <= 0) {
            return [null, $required ? "Choose an {$label}" : ''];
        }
        $u = rlc_staff_user($id, $firewallId);
        return $u['ok'] ? [(int)$u['user']['id'], ''] : [null, ucfirst($label) . ': ' . $u['error']];
    }

    /**
     * Validate the form fields of a record. @return array{errors:string[], cols:array}
     */
    function rlc_meta_validate(int $firewallId, array $in): array
    {
        [$owner, $e1] = rlc_input_user($in, 'owner_user_id', $firewallId, 'owner', true);
        [$approver, $e2] = rlc_input_user($in, 'approver_user_id', $firewallId, 'approver', false);
        $errors = array_values(array_filter([$e1, $e2]));
        $just = trim((string)($in['justification'] ?? ''));
        if ($just === '' || mb_strlen($just) > 4000) { $errors[] = 'Give a justification (at most 4000 characters)'; }
        $auth = trim((string)($in['customer_authorization'] ?? ''));
        if (mb_strlen($auth) > 4000) { $errors[] = 'The customer authorisation note is at most 4000 characters'; }
        $ticket = rlc_ticket($in, $firewallId);
        if (!$ticket['ok']) { $errors[] = $ticket['error']; }
        $interval = (int)($in['review_interval_days'] ?? 0) ?: rlc_recert_settings()['interval_days'];
        if ($interval < 7 || $interval > 1095) { $errors[] = 'The review interval is 7 to 1095 days'; }
        $due = rlc_date($in['review_due_on'] ?? null);
        $exp = rlc_date($in['expires_on'] ?? null);
        if ($due === '' || $exp === '') { $errors[] = 'Dates are YYYY-MM-DD'; }
        return ['errors' => $errors, 'cols' => ['owner_user_id' => $owner, 'justification' => $just, 'ticket_link_id' => $ticket['link_id'], 'ticket_ref' => $ticket['ref'],
                'ticket_url' => $ticket['url'], 'customer_authorization' => $auth !== '' ? $auth : null, 'approver_user_id' => $approver,
                'review_interval_days' => $interval, 'review_due_on' => $due ?: date('Y-m-d', strtotime("+{$interval} days")), 'expires_on' => $exp,
                'notify' => !empty($in['notify']) ? 1 : 0]];
    }

    /** Insert a new record for an observed rule. */
    function rlc_meta_insert(array $fw, string $kind, string $ref, array $cols, array $observed, int $backupId): int
    {
        $cols += ['firewall_id' => (int)$fw['id'], 'customer_id' => $fw['customer_id'], 'rule_kind' => $kind, 'rule_ref' => $ref,
                  'section' => $observed['section'] === 'mvc' ? 'mvc' : 'legacy', 'rule_label' => $observed['label'],
                  'rule_fingerprint' => $observed['fingerprint'], 'last_seen_at' => date('Y-m-d H:i:s'), 'last_seen_backup_id' => $backupId,
                  'last_observed_backup_id' => $backupId, 'created_by' => rlc_actor(), 'updated_by' => rlc_actor(),
                  'approved_at' => $cols['approver_user_id'] !== null ? date('Y-m-d H:i:s') : null];
        db()->prepare('INSERT INTO rule_metadata (' . implode(',', array_map(fn($c) => "`{$c}`", array_keys($cols))) . ') VALUES ('
                      . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
        $id = (int)db()->lastInsertId();
        rlc_history($id, (int)$fw['id'], 'created', 'Record created for ' . RLC_KINDS[$kind] . ' ' . $ref . ' as seen in backup #' . $backupId, 'user', $backupId);
        return $id;
    }

    /** Update a record; its history names the fields that changed. */
    function rlc_meta_update(array $existing, array $cols): void
    {
        $changed = array_keys(array_filter($cols, fn($v, $k) => (string)($existing[$k] ?? '') !== (string)($v ?? ''), ARRAY_FILTER_USE_BOTH));
        if ($cols['approver_user_id'] !== null && (int)($existing['approver_user_id'] ?? 0) !== $cols['approver_user_id']) {
            $cols['approved_at'] = date('Y-m-d H:i:s');
        }
        $set = implode(', ', array_map(fn($c) => "`{$c}` = ?", array_keys($cols)));
        db()->prepare("UPDATE rule_metadata SET {$set}, updated_by = ? WHERE id = ?")->execute([...array_values($cols), rlc_actor(), (int)$existing['id']]);
        rlc_history((int)$existing['id'], (int)$existing['firewall_id'], 'updated', $changed ? 'Changed: ' . implode(', ', $changed) : 'Saved without changes');
    }

    /**
     * Create or update the record of one rule. Creating requires the rule to exist, with that identity, in the newest
     * readable configuration backup. Callers check rule.metadata.manage; customer scope is enforced here.
     * $section picks the copy of a rule that is in both OPNsense sections; without it, the current one.
     *
     * $in: owner_user_id, justification, ticket_link_id | ticket_ref + ticket_url, customer_authorization,
     *      approver_user_id, review_interval_days, review_due_on, expires_on, notify
     * @return array{ok:bool, errors:string[], id:int}
     */
    function rlc_meta_save(int $firewallId, string $kind, string $ref, array $in, ?string $section = null): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'id' => 0];
        $fw = scope_can_firewall($firewallId) ? rlc_firewall($firewallId) : null;
        if (!$fw) {
            return $fail(['Firewall not found']);
        }
        if (!isset(RLC_KINDS[$kind]) || !rlc_valid_ref($ref)) {
            return $fail(['Not a rule identity (OPNsense uuid or pfSense tracker)']);
        }
        $inv = rlc_load_inventory($firewallId);
        $observed = rlc_inventory_rule($inv['inventory'], $kind, $ref, $section);
        $existing = rlc_meta_find($firewallId, $kind, $ref, $section ?? $observed['section'] ?? null);
        if (!$existing && $observed === null) {
            return $fail(['This rule is not in the newest configuration backup of this firewall' . ($inv['ok'] ? '' : ': ' . $inv['error'])]);
        }
        $v = rlc_meta_validate($firewallId, $in);
        if ($v['errors']) {
            return $fail($v['errors']);
        }
        $cols = $v['cols'];
        if ($existing) {
            rlc_meta_update($existing, $cols);
            $id = (int)$existing['id'];
        } else {
            $id = rlc_meta_insert($fw, $kind, $ref, $cols, $observed, (int)$inv['backup_id']);
        }
        audit_log('rule.metadata.save', ['object_type' => 'rule_metadata', 'object_id' => (string)$id, 'firewall_id' => $firewallId,
            'customer_id' => $fw['customer_id'] !== null ? (int)$fw['customer_id'] : null,
            'message' => ($existing ? 'Rule record updated: ' : 'Rule record created: ') . RLC_KINDS[$kind] . ' ' . $ref . ' on ' . $fw['hostname'],
            'metadata' => ['kind' => $kind, 'rule_ref' => $ref, 'section' => $existing['section'] ?? $observed['section'], 'owner_user_id' => $cols['owner_user_id'], 'approver_user_id' => $cols['approver_user_id'],
                           'review_due_on' => $cols['review_due_on'], 'expires_on' => $cols['expires_on']]]);
        return ['ok' => true, 'errors' => [], 'id' => $id];
    }

    /** Renew a record's expiry: an explicit, audited decision by a person, never automatic. */
    function rlc_meta_renew(int $id, string $newExpiry, string $note): array
    {
        $m = rlc_meta_get($id);
        if (!$m) { return ['ok' => false, 'error' => 'Record not found']; }
        $d = rlc_date($newExpiry);
        if (!$d || $d <= date('Y-m-d')) { return ['ok' => false, 'error' => 'Choose a new expiry date after today']; }
        $note = trim($note);
        if ($note === '' || mb_strlen($note) > 500) { return ['ok' => false, 'error' => 'Say why the rule is renewed (at most 500 characters)']; }
        db()->prepare('UPDATE rule_metadata SET expires_on = ?, renewal_note = ?, renewed_at = NOW(), renewed_by = ?, updated_by = ? WHERE id = ?')
            ->execute([$d, $note, rlc_actor(), rlc_actor(), $id]);
        rlc_history($id, (int)$m['firewall_id'], 'renewed', 'Expiry ' . ($m['expires_on'] ?? 'none') . ' -> ' . $d . ': ' . $note);
        audit_log('rule.metadata.renew', ['object_type' => 'rule_metadata', 'object_id' => (string)$id, 'firewall_id' => (int)$m['firewall_id'],
            'message' => "Rule record #{$id} renewed until {$d}", 'metadata' => ['from' => $m['expires_on'], 'to' => $d]]);
        return ['ok' => true, 'error' => ''];
    }

    /** Archive a record (kept with its history; the rule itself is untouched). */
    function rlc_meta_archive(int $id): array
    {
        $m = rlc_meta_get($id);
        if (!$m) { return ['ok' => false, 'error' => 'Record not found']; }
        db()->prepare("UPDATE rule_metadata SET status = 'archived', updated_by = ? WHERE id = ?")->execute([rlc_actor(), $id]);
        db()->prepare("UPDATE rule_reviews SET status = 'cancelled', open_key = NULL WHERE metadata_id = ? AND status = 'pending'")->execute([$id]);
        rlc_resolve_incidents($m, 'the rule record was archived');
        rlc_history($id, (int)$m['firewall_id'], 'archived', 'Record archived; the firewall rule is not changed');
        audit_log('rule.metadata.archive', ['object_type' => 'rule_metadata', 'object_id' => (string)$id, 'firewall_id' => (int)$m['firewall_id'],
            'message' => "Rule record #{$id} archived"]);
        return ['ok' => true, 'error' => ''];
    }

    function rlc_meta_history(int $id): array
    {
        $q = db()->prepare('SELECT * FROM rule_metadata_history WHERE metadata_id = ? ORDER BY id DESC LIMIT 200');
        $q->execute([$id]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Rule editor deployments that touched this rule (planner history), newest first: read from policy_deployments of
     * the firewall's rule-editor template whose revision names the rule. Never copied, so it cannot drift. $section
     * leaves out the other copy of a rule that is in both OPNsense sections.
     */
    function rlc_deployment_history(int $firewallId, string $ref, ?string $section = null): array
    {
        $q = db()->prepare("SELECT d.id, d.status, d.created_by, d.approved_by, d.created_at, d.finished_at, d.notes, r.content
                              FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id
                              JOIN policy_template_revisions r ON r.id = d.revision_id
                             WHERE t.managed_by = 'rules_editor' AND t.name = ? ORDER BY d.id DESC LIMIT 300");
        $q->execute(['Firewall rule edits: firewall #' . $firewallId]);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $d) {
            $c = json_decode((string)$d['content'], true)['components'][0] ?? [];
            if (($c['rule_ref'] ?? '') !== $ref || ($section !== null && ($c['section'] ?? '') !== $section)) { continue; }
            unset($d['content']);
            $d['operation'] = (string)($c['operation'] ?? '');
            $out[] = $d;
        }
        return $out;
    }

    /**
     * Whether this is the old copy of a filter rule that is also in the current section: OPNsense counts traffic by uuid
     * for the current copy only (inc/rule_usage.php). The newest backup is read once per firewall and backup.
     */
    function rlc_is_old_copy(int $firewallId, string $kind, string $ref, ?string $section): bool
    {
        static $both = [];
        if ($kind !== 'filter' || $section !== 'legacy' || str_starts_with($ref, 'tracker:')) { return false; }
        $q = db()->prepare('SELECT MAX(id) FROM backups WHERE firewall_id = ?');
        $q->execute([$firewallId]);
        $k = $firewallId . ':' . (int)$q->fetchColumn();
        $both[$k] ??= array_filter(rlc_load_inventory($firewallId)['inventory'], fn($key) => str_ends_with((string)$key, '|legacy'), ARRAY_FILTER_USE_KEY);
        return rlc_in_both_sections($both[$k], $kind, $ref);
    }

    /** @return array{evidence:bool, text:string, at:?string, source:?string} */
    function rlc_last_use(int $firewallId, string $kind, string $ref, ?string $section = null): array
    {
        if (rlc_is_old_copy($firewallId, $kind, $ref, $section)) {
            return ['evidence' => false, 'text' => 'No evidence (the counters belong to the copy in the current rules)', 'at' => null, 'source' => null];
        }
        $r = rule_intel_last_use($firewallId, $kind, $ref);
        if ($r !== null) {
            return ['evidence' => true, 'text' => 'Last observed use ' . $r['at'], 'at' => $r['at'], 'source' => $r['source']];
        }
        return ['evidence' => false, 'text' => 'No evidence', 'at' => null, 'source' => null];
    }

    /**
     * Where a rule that left its section went: the same rule in the other OPNsense section, when that section did not have
     * it in the backup the record was last seen in (an upgrade moved it). Null when both copies existed (one was removed),
     * when the other copy has a record of its own, or when that backup can no longer be read.
     */
    function rlc_moved_rule(array $m, array $inventory): ?array
    {
        $o = rlc_inventory_rule($inventory, $m['rule_kind'], $m['rule_ref']);
        if ($o === null || rlc_meta_find((int)$m['firewall_id'], $m['rule_kind'], $m['rule_ref'], $o['section'])) { return null; }
        $was = drift_load_backup_xml((int)$m['last_seen_backup_id']);
        if (!$was['ok'] || (int)$was['row']['firewall_id'] !== (int)$m['firewall_id']) { return null; }
        $before = rlc_inventory(rules_viewer_build($was['xml']));
        return rlc_inventory_rule($before, $m['rule_kind'], $m['rule_ref'], $m['section']) !== null
            && rlc_inventory_rule($before, $m['rule_kind'], $m['rule_ref'], $o['section']) === null ? $o : null;
    }

    /**
     * Compare a firewall's records with its newest readable backup, once per backup: a changed rule, a rule that is gone,
     * one that came back and one that moved to the other section are written to the history (source config_revision). @return array{changed:int, missing:int, back:int}
     */
    function rlc_observe_firewall(int $firewallId): array
    {
        $out = ['changed' => 0, 'missing' => 0, 'back' => 0];
        $q = db()->prepare("SELECT * FROM rule_metadata WHERE firewall_id = ? AND status IN ('active','missing')");
        $q->execute([$firewallId]);
        $rows = $q->fetchAll(PDO::FETCH_ASSOC);
        if (!$rows) { return $out; }
        $inv = rlc_load_inventory($firewallId);
        if (!$inv['ok']) { return $out; }
        $b = $inv['backup_id'];
        foreach ($rows as $m) {
            if ((int)$m['last_observed_backup_id'] >= $b) { continue; }
            $o = rlc_inventory_rule($inv['inventory'], $m['rule_kind'], $m['rule_ref'], $m['section']) ?? rlc_moved_rule($m, $inv['inventory']);
            if ($o === null) {
                if ($m['status'] === 'active') {
                    db()->prepare("UPDATE rule_metadata SET status = 'missing', missing_since = NOW(), last_observed_backup_id = ? WHERE id = ?")->execute([$b, $m['id']]);
                    rlc_history((int)$m['id'], $firewallId, 'observed_missing', "Not in configuration backup #{$b}", 'config_revision', $b);
                    $out['missing']++;
                } else {
                    db()->prepare('UPDATE rule_metadata SET last_observed_backup_id = ? WHERE id = ?')->execute([$b, $m['id']]);
                }
                continue;
            }
            if ($m['status'] === 'missing') {
                rlc_history((int)$m['id'], $firewallId, 'observed_back', "Back in configuration backup #{$b}", 'config_revision', $b);
                $out['back']++;
            } elseif ($o['section'] !== $m['section']) {
                rlc_history((int)$m['id'], $firewallId, 'observed_moved', 'Moved to the ' . RLC_SECTIONS[$o['section']] . " in configuration backup #{$b}", 'config_revision', $b);
                $out['changed']++;
            } elseif ($m['rule_fingerprint'] !== null && !hash_equals((string)$m['rule_fingerprint'], $o['fingerprint'])) {
                rlc_history((int)$m['id'], $firewallId, 'observed_change', "The rule differs in configuration backup #{$b}", 'config_revision', $b);
                $out['changed']++;
            }
            db()->prepare("UPDATE rule_metadata SET status = 'active', missing_since = NULL, rule_fingerprint = ?, rule_label = ?, section = ?,
                                  last_seen_at = NOW(), last_seen_backup_id = ?, last_observed_backup_id = ? WHERE id = ?")
                ->execute([$o['fingerprint'], $o['label'], $o['section'] === 'mvc' ? 'mvc' : 'legacy', $b, $b, $m['id']]);
        }
        return $out;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Recertification
    // -----------------------------------------------------------------------------------------------------------------

    function rlc_review_get(int $id): ?array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $q = db()->prepare("SELECT r.*, m.rule_kind, m.rule_ref, m.section, m.rule_label, m.review_interval_days, m.notify, m.owner_user_id,
                                   f.hostname, d.username AS delegate_name
                              FROM rule_reviews r JOIN rule_metadata m ON m.id = r.metadata_id JOIN firewalls f ON f.id = r.firewall_id
                         LEFT JOIN users d ON d.id = r.delegated_to WHERE r.id = ? AND {$w}");
        $q->execute(array_merge([$id], $p));
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** The review queue in scope, per customer when given: pending first, by due date. */
    function rlc_queue(?int $customerId = null, bool $includeDecided = false, int $limit = 500): array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $where = [$w];
        if ($customerId) { $where[] = 'f.customer_id = ?'; $p[] = $customerId; }
        if (!$includeDecided) { $where[] = "r.status = 'pending'"; }
        $q = db()->prepare('SELECT r.*, m.rule_kind, m.rule_ref, m.section, m.rule_label, m.status AS rule_status, f.hostname, c.name AS customer_name,
                                   d.username AS delegate_name, o.username AS owner_name
                              FROM rule_reviews r JOIN rule_metadata m ON m.id = r.metadata_id JOIN firewalls f ON f.id = r.firewall_id
                         LEFT JOIN customers c ON c.id = f.customer_id LEFT JOIN users d ON d.id = r.delegated_to LEFT JOIN users o ON o.id = m.owner_user_id
                             WHERE ' . implode(' AND ', $where) . " ORDER BY (r.status = 'pending') DESC, r.due_on, r.id LIMIT " . max(1, min(5000, $limit)));
        $q->execute($p);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /** Raise an incident unless the rule's notifications are off or alert policy mutes it. @return array{id:int, note:string} */
    function rlc_raise(string $type, int $firewallId, string $objectKey, bool $notify, string $title, string $detail): array
    {
        if (!$notify) { return ['id' => 0, 'note' => 'notifications are off for this rule']; }
        if (!alert_policy_allows($type, $firewallId, $objectKey)) { return ['id' => 0, 'note' => "{$type} is muted by alert policy"]; }
        $id = alert_raise($type, ['firewall_id' => $firewallId, 'object_key' => $objectKey, 'title' => mb_substr($title, 0, 255), 'detail' => $detail]);
        return ['id' => $id, 'note' => $id ? '' : 'the incident could not be recorded'];
    }

    function rlc_resolve_incidents(array $meta, string $why): void
    {
        foreach (['rule.recert_due', 'rule.recert_overdue'] as $t) {
            alert_resolve($t, (int)$meta['firewall_id'], 'rule_meta:' . (int)($meta['metadata_id'] ?? $meta['id']), $why);
        }
    }

    /**
     * One pass of the recertification queue. Opens a review when a record's review date or expiry is within the reminder
     * lead time; sends its reminder ONCE (reminder_sent_at) and its escalation ONCE (escalated_at, after the due date plus
     * the escalation delay). Re-running changes nothing that was already sent.
     * @return array{opened:int, reminded:int, escalated:int}
     */
    function rlc_recert_step(?int $now = null): array
    {
        $now ??= time();
        $s = rlc_recert_settings();
        $today = date('Y-m-d', $now);
        $lead = date('Y-m-d', strtotime("+{$s['reminder_days']} days", $now));
        $out = ['opened' => 0, 'reminded' => 0, 'escalated' => 0];

        $q = db()->prepare("SELECT m.*, f.customer_id AS fw_customer_id FROM rule_metadata m JOIN firewalls f ON f.id = m.firewall_id
                             WHERE m.status IN ('active','missing')
                               AND ((m.review_due_on IS NOT NULL AND m.review_due_on <= ?) OR (m.expires_on IS NOT NULL AND m.expires_on <= ?))
                               AND NOT EXISTS (SELECT 1 FROM rule_reviews r WHERE r.open_key = m.id)");
        $q->execute([$lead, $lead]);
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $m) {
            $expiry = $m['expires_on'] !== null && $m['expires_on'] <= $lead
                      && ($m['review_due_on'] === null || $m['expires_on'] <= $m['review_due_on']);
            $due = $expiry ? (string)$m['expires_on'] : (string)$m['review_due_on'];
            try {
                db()->prepare("INSERT INTO rule_reviews (metadata_id, firewall_id, customer_id, reason, due_on, open_key) VALUES (?,?,?,?,?,?)")
                    ->execute([$m['id'], $m['firewall_id'], $m['fw_customer_id'], $expiry ? 'expiry' : 'periodic', $due, $m['id']]);
            } catch (PDOException $e) {
                continue;   // a concurrent run opened it
            }
            rlc_history((int)$m['id'], (int)$m['firewall_id'], 'review_opened', ($expiry ? 'Expiry review' : 'Periodic review') . " due {$due}", 'system');
            $out['opened']++;
        }

        $pending = db()->query("SELECT r.*, m.notify, m.rule_label, m.rule_kind, m.rule_ref, f.hostname FROM rule_reviews r
                                  JOIN rule_metadata m ON m.id = r.metadata_id JOIN firewalls f ON f.id = r.firewall_id
                                 WHERE r.status = 'pending'")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($pending as $r) {
            $key = 'rule_meta:' . (int)$r['metadata_id'];
            $what = (RLC_KINDS[$r['rule_kind']] ?? 'Rule') . ' "' . mb_substr((string)$r['rule_label'], 0, 80) . '" on ' . $r['hostname'];
            if ($r['reminder_sent_at'] === null) {
                $claim = db()->prepare('UPDATE rule_reviews SET reminder_sent_at = ? WHERE id = ? AND reminder_sent_at IS NULL');
                $claim->execute([date('Y-m-d H:i:s', $now), $r['id']]);
                if ($claim->rowCount() === 1) {
                    $inc = rlc_raise('rule.recert_due', (int)$r['firewall_id'], $key, (int)$r['notify'] === 1, "Rule review due {$r['due_on']}: {$what}",
                                     ($r['reason'] === 'expiry' ? 'The rule authorisation expires' : 'The rule is due for recertification') . " on {$r['due_on']}. Review it in Rule lifecycle.");
                    db()->prepare('UPDATE rule_reviews SET reminder_incident_id = ?, notify_note = ? WHERE id = ?')->execute([$inc['id'] ?: null, $inc['note'] ?: null, $r['id']]);
                    rlc_history((int)$r['metadata_id'], (int)$r['firewall_id'], 'reminder', 'Reminder ' . ($inc['id'] ? "raised as incident #{$inc['id']}" : 'not raised: ' . $inc['note']), 'system');
                    $out['reminded']++;
                }
            }
            $escalateOn = date('Y-m-d', strtotime($r['due_on'] . " +{$s['escalate_days']} days"));
            if ($r['escalated_at'] === null && $today > $escalateOn) {
                $claim = db()->prepare('UPDATE rule_reviews SET escalated_at = ? WHERE id = ? AND escalated_at IS NULL');
                $claim->execute([date('Y-m-d H:i:s', $now), $r['id']]);
                if ($claim->rowCount() === 1) {
                    $inc = rlc_raise('rule.recert_overdue', (int)$r['firewall_id'], $key, (int)$r['notify'] === 1, "Rule review overdue since {$r['due_on']}: {$what}",
                                     "No decision was recorded within {$s['escalate_days']} day(s) of the due date" . ($r['delegated_to'] ? ' (delegated review)' : '') . '.');
                    db()->prepare('UPDATE rule_reviews SET escalation_incident_id = ? WHERE id = ?')->execute([$inc['id'] ?: null, $r['id']]);
                    rlc_history((int)$r['metadata_id'], (int)$r['firewall_id'], 'escalated', 'Escalation ' . ($inc['id'] ? "raised as incident #{$inc['id']}" : 'not raised: ' . $inc['note']), 'system');
                    $out['escalated']++;
                }
            }
        }
        return $out;
    }

    /** Delegate a pending review to another staff member who holds rule.recertify and can see the firewall. */
    function rlc_review_delegate(int $reviewId, int $userId): array
    {
        $r = rlc_review_get($reviewId);
        if (!$r || $r['status'] !== 'pending') { return ['ok' => false, 'error' => 'Review not found or already decided']; }
        $u = rlc_staff_user($userId, (int)$r['firewall_id'], 'rule.recertify');
        if (!$u['ok']) { return ['ok' => false, 'error' => $u['error']]; }
        db()->prepare('UPDATE rule_reviews SET delegated_to = ?, delegated_by = ?, delegated_at = NOW() WHERE id = ? AND status = "pending"')
            ->execute([$userId, rlc_actor(), $reviewId]);
        rlc_history((int)$r['metadata_id'], (int)$r['firewall_id'], 'delegated', 'Review delegated to ' . $u['user']['username']);
        audit_log('rule.review.delegate', ['object_type' => 'rule_review', 'object_id' => (string)$reviewId, 'firewall_id' => (int)$r['firewall_id'],
            'message' => "Rule review #{$reviewId} delegated to {$u['user']['username']}", 'metadata' => ['delegated_to' => $userId]]);
        return ['ok' => true, 'error' => ''];
    }

    /**
     * Record a decision. keep: next review after the interval (an expiry review also needs a new expiry date: a renewal).
     * change: recorded; the change itself goes through the rule editor. remove: a filter rule becomes a PLANNED rule
     * editor deployment (never approved or applied here); a NAT rule is recorded for a manual plan (the rule editor plans
     * filter rules only). A delegated review is decided by the delegate or an administrator.
     * @return array{ok:bool, error:string, deployment_id:int}
     */
    function rlc_review_decide(int $reviewId, string $decision, string $note, ?string $newExpiry = null): array
    {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'deployment_id' => 0];
        $r = rlc_review_get($reviewId);
        if (!$r || $r['status'] !== 'pending') { return $fail('Review not found or already decided'); }
        if (!in_array($decision, ['keep', 'change', 'remove'], true)) { return $fail('Choose keep, change or remove'); }
        $note = trim($note);
        if ($note === '' || mb_strlen($note) > 1000) { return $fail('Record the reason for the decision (at most 1000 characters)'); }
        if ($r['delegated_to'] !== null && (int)$r['delegated_to'] !== (int)($_SESSION['user_id'] ?? 0) && current_role() !== 'admin') {
            return $fail('This review is delegated to ' . $r['delegate_name'] . '; only they or an administrator can decide it');
        }
        $fwId = (int)$r['firewall_id'];
        $depId = 0;
        $detail = '';
        $renew = null;
        if ($decision === 'keep' && $r['reason'] === 'expiry') {
            $renew = rlc_date($newExpiry);
            if (!$renew || $renew <= date('Y-m-d')) { return $fail('Keeping a rule whose authorisation expires needs a new expiry date after today (a renewal)'); }
        }
        if ($decision === 'remove') {
            if ($r['rule_kind'] !== 'filter') {
                $detail = 'Removal requested; the rule editor plans filter rules only, so plan this NAT rule removal by hand';
            } else {
                if (!can('template.manage')) { return $fail('Planning the removal needs template.manage'); }
                $fw = platform_firewall($fwId);
                $root = $fw ? rules_editor_root($fw, $err) : null;
                $rule = $root ? rules_editor_rule($root, (string)$r['section'], (string)$r['rule_ref']) : null;
                if (!$fw || !$rule) { return $fail('The rule is not in the newest configuration backup; nothing to plan'); }
                $plan = rules_editor_plan($fw, ['op' => 'delete', 'section' => (string)$r['section'], 'ref' => (string)$r['rule_ref'], 'fingerprint' => $rule['fingerprint']]);
                if (!$plan['ok']) { return $fail('The removal could not be planned: ' . implode('; ', $plan['errors'])); }
                $depId = (int)$plan['deployment_id'];
                $detail = "Removal planned as deployment #{$depId} (not approved; it goes through approval and the policy pipeline)";
            }
        }
        db()->prepare("UPDATE rule_reviews SET status = 'decided', open_key = NULL, decision = ?, decision_note = ?, decided_by = ?, decided_at = NOW(), plan_deployment_id = ?
                        WHERE id = ? AND status = 'pending'")->execute([$decision, $note, rlc_actor(), $depId ?: null, $reviewId]);
        $interval = max(7, (int)$r['review_interval_days']);
        $next = date('Y-m-d', strtotime("+{$interval} days"));
        if ($renew !== null) {
            db()->prepare('UPDATE rule_metadata SET review_due_on = ?, expires_on = ?, renewal_note = ?, renewed_at = NOW(), renewed_by = ?, updated_by = ? WHERE id = ?')
                ->execute([$next, $renew, mb_substr($note, 0, 500), rlc_actor(), rlc_actor(), $r['metadata_id']]);
        } else {
            db()->prepare('UPDATE rule_metadata SET review_due_on = ?, updated_by = ? WHERE id = ?')->execute([$next, rlc_actor(), $r['metadata_id']]);
        }
        rlc_resolve_incidents($r, "review decided: {$decision}");
        rlc_history((int)$r['metadata_id'], $fwId, 'review_decided', "Decision {$decision}: {$note}" . ($renew ? "; renewed until {$renew}" : '') . ($detail ? "; {$detail}" : ''), 'user', null, $depId ?: null);
        audit_log('rule.review.decide', ['object_type' => 'rule_review', 'object_id' => (string)$reviewId, 'firewall_id' => $fwId,
            'message' => "Rule review #{$reviewId}: {$decision}" . ($depId ? " (removal planned as deployment #{$depId})" : ''),
            'metadata' => ['decision' => $decision, 'deployment_id' => $depId ?: null, 'renewed_until' => $renew]]);
        return ['ok' => true, 'error' => $detail, 'deployment_id' => $depId];
    }

    /** Open a review now (manual), when none is pending. */
    function rlc_review_open(int $metaId): array
    {
        $m = rlc_meta_get($metaId);
        if (!$m || $m['status'] === 'archived') { return ['ok' => false, 'error' => 'Record not found']; }
        try {
            db()->prepare("INSERT INTO rule_reviews (metadata_id, firewall_id, customer_id, reason, due_on, open_key) VALUES (?,?,?, 'manual', CURDATE(), ?)")
                ->execute([$metaId, $m['firewall_id'], $m['fw_customer_id'], $metaId]);
        } catch (PDOException $e) {
            return ['ok' => false, 'error' => 'A review of this rule is already open'];
        }
        rlc_history($metaId, (int)$m['firewall_id'], 'review_opened', 'Review opened by hand');
        return ['ok' => true, 'error' => ''];
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Evidence export
    // -----------------------------------------------------------------------------------------------------------------

    /** Free text for an export: credential-looking material and URL paths removed, length capped. */
    function rlc_redact(?string $s, int $max = 1000): string
    {
        return mb_substr(integration_redact_string((string)$s), 0, $max);
    }

    /**
     * Evidence for auditors: records, reviews and temporary access grants in the caller's scope (optionally one customer),
     * redacted. No configuration content, no ticket URL paths, no secrets.
     * @return array{generated_at:string, scope:string, records:array, reviews:array, grants:array}
     */
    function rlc_export_data(?int $customerId = null): array
    {
        $records = [];
        foreach (rlc_register(['customer_id' => $customerId ?? 0], 5000) as $m) {
            $records[] = ['id' => (int)$m['id'], 'firewall' => $m['hostname'], 'customer' => $m['customer_name'], 'kind' => $m['rule_kind'],
                'rule_ref' => $m['rule_ref'], 'section' => $m['section'], 'rule' => rlc_redact($m['rule_label'], 255), 'status' => $m['status'], 'owner' => $m['owner_name'],
                'justification' => rlc_redact($m['justification']), 'ticket_ref' => $m['ticket_ref'], 'ticket_link' => rlc_redact($m['ticket_url'], 200),
                'customer_authorization' => rlc_redact($m['customer_authorization']), 'approver' => $m['approver_name'], 'approved_at' => $m['approved_at'],
                'review_due_on' => $m['review_due_on'], 'expires_on' => $m['expires_on'], 'renewed_at' => $m['renewed_at'],
                'last_seen_at' => $m['last_seen_at'], 'last_use' => rlc_last_use((int)$m['firewall_id'], $m['rule_kind'], $m['rule_ref'], $m['section'])['text']];
        }
        $reviews = [];
        foreach (rlc_queue($customerId, true, 5000) as $r) {
            $reviews[] = ['id' => (int)$r['id'], 'record_id' => (int)$r['metadata_id'], 'firewall' => $r['hostname'], 'reason' => $r['reason'], 'due_on' => $r['due_on'],
                'status' => $r['status'], 'delegated_to' => $r['delegate_name'], 'reminder_sent_at' => $r['reminder_sent_at'], 'escalated_at' => $r['escalated_at'],
                'decision' => $r['decision'], 'decision_note' => rlc_redact($r['decision_note']), 'decided_by' => $r['decided_by'], 'decided_at' => $r['decided_at'],
                'removal_deployment_id' => $r['plan_deployment_id'] !== null ? (int)$r['plan_deployment_id'] : null];
        }
        $grants = [];
        if (function_exists('rla_list')) {
            foreach (rla_list($customerId, 5000) as $g) {
                $grants[] = ['id' => (int)$g['id'], 'firewall' => $g['hostname'], 'status' => $g['status'], 'requested_by' => $g['requested_by'],
                    'approved_by' => $g['approved_by'], 'timezone' => $g['timezone'], 'starts_utc' => gmdate('c', (int)$g['starts_epoch']),
                    'ends_utc' => gmdate('c', (int)$g['ends_epoch']), 'reason' => rlc_redact($g['reason']), 'customer_authorization' => rlc_redact($g['customer_authorization']),
                    'ticket_ref' => $g['ticket_ref'], 'activation_deployment_id' => $g['activation_deployment_id'], 'reversion_deployment_id' => $g['reversion_deployment_id'],
                    'unresolved_reason' => $g['unresolved_reason'], 'revoked_at' => $g['revoked_at'], 'revoked_confirmed_backup_id' => $g['revoked_confirmed_backup_id']];
            }
        }
        return ['generated_at' => gmdate('c'), 'scope' => $customerId ? 'customer #' . $customerId : (scope_customer_ids() === null ? 'all customers' : 'your customers'),
                'records' => $records, 'reviews' => $reviews, 'grants' => $grants];
    }

    function rlc_csv_cell($v): string
    {
        $v = (string)$v;
        return ($v !== '' && strpbrk($v[0], "=+-@\t\r") !== false) ? "'" . $v : $v;
    }

    /** CSV of one section of the export ('records', 'reviews' or 'grants'). */
    function rlc_export_csv(array $data, string $section): string
    {
        $rows = $data[$section] ?? [];
        $fh = fopen('php://temp', 'w+');
        if ($rows) {
            fputcsv($fh, array_keys($rows[0]), ',', '"', '\\');
            foreach ($rows as $row) { fputcsv($fh, array_map('rlc_csv_cell', array_values($row)), ',', '"', '\\'); }
        } else {
            fputcsv($fh, ['no rows'], ',', '"', '\\');
        }
        rewind($fh);
        $csv = (string)stream_get_contents($fh);
        fclose($fh);
        return $csv;
    }

    /** One scheduled pass (cron/rule_lifecycle.php). Held while this instance may not dispatch. */
    function rule_lifecycle_step(?int $now = null): array
    {
        $gate = instance_dispatch_allowed('rule_lifecycle');
        if (!$gate['ok']) {
            return ['held' => true, 'reason' => $gate['reason']];
        }
        $out = ['held' => false, 'reason' => ''];
        $obs = ['changed' => 0, 'missing' => 0, 'back' => 0];
        foreach (db()->query("SELECT DISTINCT firewall_id FROM rule_metadata WHERE status IN ('active','missing')")->fetchAll(PDO::FETCH_COLUMN) as $fw) {
            foreach (rlc_observe_firewall((int)$fw) as $k => $v) { $obs[$k] += $v; }
        }
        $out['observed'] = $obs;
        $out['recert'] = rlc_recert_step($now);
        require_once __DIR__ . '/rule_access.php';
        $out['access'] = rla_step($now);
        return $out;
    }
}
