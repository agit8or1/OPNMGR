<?php
/**
 * Circuit inventory (roadmap circuits.inventory, docs/CIRCUITS.md): one WAN circuit per row, owned by a customer and
 * optionally a site, linked to the firewall WAN interface / gateway that carries it.
 *
 * Every read goes through staff customer scope (inc/scope.php): circuit_get_scoped() answers null for a circuit
 * outside the caller's scope, exactly like a missing one, and pages turn both into 404. A link may only name a firewall
 * of the circuit's own customer, so a circuit cannot pull another customer's telemetry into its dashboard or report.
 * Writers audit every change; they do not check capabilities themselves - the pages do (inc/permissions.php
 * circuit.manage, pinned in tests/role_gate_test.php).
 */

require_once __DIR__ . '/../scope.php';
require_once __DIR__ . '/../audit.php';

if (!function_exists('circuit_fields')) {
    /** Editable columns => [type, max length or range]. */
    function circuit_fields(): array {
        return [
            'name' => ['str', 120, true], 'provider' => ['str', 120, true], 'account_ref' => ['str', 120, false],
            'contact_name' => ['str', 120, false], 'contact_phone' => ['str', 50, false], 'contact_email' => ['email', 190, false],
            'plan_down_mbps' => ['int', 400000, false], 'plan_up_mbps' => ['int', 400000, false],
            'monthly_cost' => ['money', 0, false], 'currency' => ['currency', 3, false],
            'contract_start' => ['date', 0, false], 'contract_end' => ['date', 0, false],
            'sla_availability_pct' => ['pct', 0, false], 'sla_window' => ['enum', ['month', 'quarter', 'year'], true],
            'sla_min_outage_minutes' => ['int', 1440, false], 'sla_exclusions' => ['str', 2000, false],
            'test_consent' => ['bool', 0, false], 'test_window_start' => ['time', 0, false], 'test_window_end' => ['time', 0, false],
            'test_window_days' => ['days', 0, false], 'test_max_concurrent' => ['int', 10, false], 'test_budget_mb' => ['int', 10000000, false],
            'notes' => ['str', 2000, false],
        ];
    }
}

if (!function_exists('circuit_value_checkers')) {
    /**
     * One checker per field type: fn(string $value, string $field, mixed $limit): [value, error]. Kept as a table so each
     * rule stays small (code quality limit on complexity).
     */
    function circuit_value_checkers(): array {
        $num = fn($v, float $lo, float $hi, bool $loOpen) => is_numeric($v) && ($loOpen ? (float)$v > $lo : (float)$v >= $lo) && (float)$v <= $hi;
        return [
            'str' => fn($v, $k, $lim) => [mb_substr($v, 0, $lim), null],
            'email' => fn($v, $k, $lim) => filter_var($v, FILTER_VALIDATE_EMAIL) ? [mb_substr($v, 0, $lim), null] : [null, 'Contact e-mail is not an address'],
            'int' => fn($v, $k, $lim) => (ctype_digit($v) && (int)$v <= $lim) ? [(int)$v, null] : [null, "{$k} must be a whole number 0-{$lim}"],
            'money' => fn($v, $k, $lim) => $num($v, 0, 1e10 - 0.01, false) ? [round((float)$v, 2), null] : [null, 'Cost must be a positive amount'],
            'currency' => fn($v, $k, $lim) => preg_match('/^[A-Za-z]{3}$/', $v) ? [strtoupper($v), null] : [null, 'Currency is a three-letter ISO 4217 code'],
            'date' => function ($v, $k, $lim) {
                $d = DateTimeImmutable::createFromFormat('!Y-m-d', $v);
                return ($d && $d->format('Y-m-d') === $v) ? [$v, null] : [null, "{$k} must be YYYY-MM-DD"];
            },
            'time' => fn($v, $k, $lim) => preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $v) ? [$v . ':00', null] : [null, "{$k} must be HH:MM"],
            'pct' => fn($v, $k, $lim) => $num($v, 0, 100, true) ? [round((float)$v, 4), null] : [null, 'SLA availability is a percentage above 0 and at most 100'],
            'enum' => fn($v, $k, $lim) => in_array($v, $lim, true) ? [$v, null] : [null, "{$k} is not a known value"],
            'bool' => fn($v, $k, $lim) => [empty($v) ? 0 : 1, null],
            'days' => function ($v, $k, $lim) {
                $days = array_values(array_unique(array_filter(array_map('trim', explode(',', $v)), fn($d) => $d !== '')));
                foreach ($days as $d) { if (!preg_match('/^[0-6]$/', $d)) { return [null, 'Test days are numbers 0 (Sunday) to 6']; } }
                sort($days);
                return [$days ? implode(',', $days) : null, null];
            },
        ];
    }
}

if (!function_exists('circuit_clean_value')) {
    /** @return array{0:mixed,1:?string} [value, error] */
    function circuit_clean_value(string $k, array $spec, $raw): array {
        [$type, $lim] = $spec;
        $v = is_scalar($raw) ? trim((string)$raw) : '';
        if ($v === '') {
            $zero = $type === 'bool' || in_array($k, ['sla_min_outage_minutes', 'test_budget_mb'], true);
            return [$zero ? 0 : null, null];
        }
        $check = circuit_value_checkers()[$type] ?? null;
        return $check === null ? [null, "{$k}: unsupported"] : $check($v, $k, $lim);
    }
}

if (!function_exists('circuit_validate')) {
    /** @return array{ok:bool, error:string, data:array} */
    function circuit_validate(array $in): array {
        $data = [];
        foreach (circuit_fields() as $k => $spec) {
            [$v, $err] = circuit_clean_value($k, $spec, $in[$k] ?? null);
            if ($err !== null) { return ['ok' => false, 'error' => $err, 'data' => []]; }
            if ($v === null && !empty($spec[2])) {
                if ($k === 'sla_window') { $v = 'month'; } else { return ['ok' => false, 'error' => "{$k} is required", 'data' => []]; }
            }
            $data[$k] = $v;
        }
        $data['test_max_concurrent'] = max(1, (int)($data['test_max_concurrent'] ?? 1));
        if ($data['contract_start'] && $data['contract_end'] && $data['contract_end'] < $data['contract_start']) {
            return ['ok' => false, 'error' => 'Contract end is before its start', 'data' => []];
        }
        if (($data['monthly_cost'] !== null) !== ($data['currency'] !== null)) {
            return ['ok' => false, 'error' => 'Give the cost together with its currency', 'data' => []];
        }
        if (($data['test_window_start'] === null) !== ($data['test_window_end'] === null)) {
            return ['ok' => false, 'error' => 'A test window needs both a start and an end', 'data' => []];
        }
        return ['ok' => true, 'error' => '', 'data' => $data];
    }
}

if (!function_exists('circuit_save')) {
    /**
     * Create or update a circuit. The customer (and site) must be inside the caller's scope, and a site must belong to
     * the customer. An update never moves a circuit to another customer.
     * @return array{ok:bool, error:string, id:int}
     */
    function circuit_save(array $in, ?int $id, string $actor): array {
        $v = circuit_validate($in);
        if (!$v['ok']) { return ['ok' => false, 'error' => $v['error'], 'id' => 0]; }
        $d = $v['data'];
        if ($id) {
            $cur = circuit_get_scoped($id);
            if (!$cur) { return ['ok' => false, 'error' => 'Circuit not found', 'id' => 0]; }
            $customerId = (int)$cur['customer_id'];
        } else {
            $customerId = (int)($in['customer_id'] ?? 0);
            if ($customerId <= 0 || !scope_can_customer($customerId)) { return ['ok' => false, 'error' => 'Customer not found', 'id' => 0]; }
            $s = db()->prepare('SELECT id FROM customers WHERE id = ?');
            $s->execute([$customerId]);
            if (!$s->fetchColumn()) { return ['ok' => false, 'error' => 'Customer not found', 'id' => 0]; }
        }
        $siteId = (int)($in['site_id'] ?? 0) ?: null;
        if ($siteId !== null) {
            $s = db()->prepare('SELECT id FROM sites WHERE id = ? AND customer_id = ?');
            $s->execute([$siteId, $customerId]);
            if (!$s->fetchColumn()) { return ['ok' => false, 'error' => 'That site does not belong to the customer', 'id' => 0]; }
        }
        $d['site_id'] = $siteId;
        $cols = array_keys($d);
        if ($id) {
            $set = implode(', ', array_map(fn($c) => "`$c` = ?", $cols));
            db()->prepare("UPDATE circuits SET $set WHERE id = ? AND customer_id = ?")->execute([...array_values($d), $id, $customerId]);
        } else {
            $names = implode(', ', array_map(fn($c) => "`$c`", $cols));
            $ph = implode(', ', array_fill(0, count($cols), '?'));
            db()->prepare("INSERT INTO circuits (customer_id, created_by, $names) VALUES (?, ?, $ph)")->execute([$customerId, $actor, ...array_values($d)]);
            $id = (int)db()->lastInsertId();
        }
        audit_log('circuit.save', ['object_type' => 'circuit', 'object_id' => (string)$id, 'customer_id' => $customerId, 'site_id' => $siteId,
            'message' => "Circuit {$d['name']} ({$d['provider']}) saved by {$actor}",
            'metadata' => ['test_consent' => $d['test_consent'], 'test_budget_mb' => $d['test_budget_mb'], 'sla_availability_pct' => $d['sla_availability_pct']]]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }
}

if (!function_exists('circuit_get_scoped')) {
    /** The circuit with its customer and site time zone, or null when missing OR outside the caller's scope. */
    function circuit_get_scoped(int $id, ?int $userId = null): ?array {
        if ($id <= 0) { return null; }
        $s = db()->prepare('SELECT c.*, cu.name AS customer_name, cu.timezone AS customer_tz, s.name AS site_name, s.timezone AS site_tz
                              FROM circuits c JOIN customers cu ON cu.id = c.customer_id LEFT JOIN sites s ON s.id = c.site_id
                             WHERE c.id = ?');
        $s->execute([$id]);
        $c = $s->fetch(PDO::FETCH_ASSOC);
        if (!$c || !scope_can_customer((int)$c['customer_id'], $userId)) { return null; }
        $tz = ($c['site_tz'] ?? '') ?: (($c['customer_tz'] ?? '') ?: 'UTC');
        try { new DateTimeZone($tz); } catch (Throwable $e) { $tz = 'UTC'; }
        $c['timezone'] = $tz;
        return $c;
    }
}

if (!function_exists('circuit_list')) {
    /** Circuits in the caller's scope, optionally for one customer. */
    function circuit_list(?int $customerId = null, ?int $userId = null): array {
        [$w, $p] = scope_sql('c.customer_id', $userId);
        $sql = "SELECT c.id, c.name, c.provider, c.customer_id, c.site_id, c.plan_down_mbps, c.plan_up_mbps, c.monthly_cost, c.currency,
                       c.contract_end, c.sla_availability_pct, c.test_consent, c.is_active, c.outage_down_since,
                       cu.name AS customer_name, s.name AS site_name,
                       (SELECT COUNT(*) FROM circuit_links l WHERE l.circuit_id = c.id) AS links
                  FROM circuits c JOIN customers cu ON cu.id = c.customer_id LEFT JOIN sites s ON s.id = c.site_id
                 WHERE $w";
        if ($customerId) { $sql .= ' AND c.customer_id = ?'; $p[] = $customerId; }
        $s = db()->prepare($sql . ' ORDER BY cu.name, c.name, c.id');
        $s->execute($p);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('circuit_links')) {
    /** Links with the firewall's identity and thresholds. Only firewalls of the circuit's own customer are returned. */
    function circuit_links(array $circuit): array {
        $s = db()->prepare('SELECT l.*, f.hostname, f.site_id AS fw_site_id, f.customer_id AS fw_customer_id, f.checkin_interval,
                                   f.offline_alert_threshold, UNIX_TIMESTAMP(f.enrolled_at) AS enrolled_ts, UNIX_TIMESTAMP(f.last_checkin) AS last_checkin_ts
                              FROM circuit_links l JOIN firewalls f ON f.id = l.firewall_id
                             WHERE l.circuit_id = ? AND f.customer_id = ? ORDER BY l.role, l.id');
        $s->execute([(int)$circuit['id'], (int)$circuit['customer_id']]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('circuit_link_save')) {
    /** Link a firewall (of the circuit's own customer) and its WAN interface / gateway. @return array{ok:bool,error:string} */
    function circuit_link_save(array $circuit, int $firewallId, string $iface, string $gateway, string $role, string $actor): array {
        $s = db()->prepare('SELECT id FROM firewalls WHERE id = ? AND customer_id = ?');
        $s->execute([$firewallId, (int)$circuit['customer_id']]);
        if (!$s->fetchColumn()) { return ['ok' => false, 'error' => 'That firewall does not belong to the circuit\'s customer']; }
        $clean = fn(string $v) => preg_match('/^[A-Za-z0-9_.:-]{1,64}$/D', $v) ? $v : null;
        $iface = trim($iface); $gateway = trim($gateway);
        if (($iface !== '' && $clean($iface) === null) || ($gateway !== '' && $clean($gateway) === null)) {
            return ['ok' => false, 'error' => 'Interface and gateway names are letters, digits, _ . : - (up to 64)'];
        }
        $role = $role === 'backup' ? 'backup' : 'primary';
        db()->prepare('INSERT INTO circuit_links (circuit_id, firewall_id, wan_interface, gateway_name, role) VALUES (?,?,?,?,?)
                       ON DUPLICATE KEY UPDATE wan_interface = VALUES(wan_interface), gateway_name = VALUES(gateway_name), role = VALUES(role)')
            ->execute([(int)$circuit['id'], $firewallId, $iface ?: null, $gateway ?: null, $role]);
        audit_log('circuit.link', ['object_type' => 'circuit', 'object_id' => (string)$circuit['id'], 'firewall_id' => $firewallId,
            'customer_id' => (int)$circuit['customer_id'], 'message' => "Circuit {$circuit['name']} linked to firewall {$firewallId} by {$actor}",
            'metadata' => ['interface' => $iface, 'gateway' => $gateway, 'role' => $role]]);
        return ['ok' => true, 'error' => ''];
    }

    function circuit_link_remove(array $circuit, int $firewallId, string $actor): bool {
        $d = db()->prepare('DELETE FROM circuit_links WHERE circuit_id = ? AND firewall_id = ?');
        $d->execute([(int)$circuit['id'], $firewallId]);
        if ($d->rowCount() > 0) {
            audit_log('circuit.unlink', ['object_type' => 'circuit', 'object_id' => (string)$circuit['id'], 'firewall_id' => $firewallId,
                'customer_id' => (int)$circuit['customer_id'], 'message' => "Circuit {$circuit['name']} unlinked from firewall {$firewallId} by {$actor}"]);
        }
        return $d->rowCount() > 0;
    }

    function circuit_set_active(array $circuit, bool $active, string $actor): void {
        db()->prepare('UPDATE circuits SET is_active = ? WHERE id = ?')->execute([$active ? 1 : 0, (int)$circuit['id']]);
        audit_log($active ? 'circuit.activate' : 'circuit.retire', ['object_type' => 'circuit', 'object_id' => (string)$circuit['id'],
            'customer_id' => (int)$circuit['customer_id'], 'message' => "Circuit {$circuit['name']} " . ($active ? 'reactivated' : 'retired') . " by {$actor}"]);
    }
}

if (!function_exists('circuit_link_candidates')) {
    /** Firewalls of the circuit's customer with their known WAN interfaces and gateways, for the link form. */
    function circuit_link_candidates(array $circuit): array {
        $s = db()->prepare('SELECT f.id, f.hostname, f.wan_interfaces FROM firewalls f WHERE f.customer_id = ? ORDER BY f.hostname');
        $s->execute([(int)$circuit['customer_id']]);
        $out = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $f) {
            $g = db()->prepare('SELECT name, interface FROM firewall_gateways WHERE firewall_id = ? ORDER BY name');
            $g->execute([(int)$f['id']]);
            $f['gateways'] = $g->fetchAll(PDO::FETCH_ASSOC);
            $out[] = $f;
        }
        return $out;
    }
}
