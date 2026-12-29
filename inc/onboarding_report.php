<?php
/**
 * Guided MSP onboarding: read-only baseline, first-day report, permission preview and customer blueprints
 * (docs/ONBOARDING.md).
 *
 * Everything here reads what OPNManager already stores - the latest backup, the last check-in, the agent version,
 * exposure assessments, CARP state, LAN networks - and writes only to the onboarding tables. Nothing is sent to a
 * firewall and no command is queued: the baseline is a snapshot of stored evidence, not a collection run.
 *
 * Blueprints hold placeholders for local addressing ({site_index}) and service exceptions ({site_lan}); they are
 * rendered as previews against a batch and never applied or pushed.
 */

require_once __DIR__ . '/onboarding.php';

if (!defined('OB_MGMT_FINDINGS')) {
    // Exposure checks (inc/security/exposure.php) that describe how the firewall itself is managed.
    define('OB_MGMT_FINDINGS', ['mgmt_exposed', 'webgui_http', 'ssh_root_password']);
    define('OB_BLUEPRINT_MAX_EXCEPTIONS', 50);
}

if (!function_exists('ob_collect_baseline')) {
    /** Store the read-only baseline on every row of a batch that names a firewall. Returns the rows updated. */
    function ob_collect_baseline(int $batchId): int {
        $s = db()->prepare('SELECT id, firewall_id FROM onboarding_rows WHERE batch_id = ? AND firewall_id IS NOT NULL');
        $s->execute([$batchId]);
        $n = 0;
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $fw = ob_firewall_evidence((int)$row['firewall_id']);
            if ($fw === null) {
                continue;
            }
            $baseline = ['collected_at' => date('Y-m-d H:i:s'), 'source' => 'stored data only (no command sent)',
                         'last_checkin' => $fw['last_checkin'], 'agent_version' => $fw['agent_version'],
                         'platform' => trim(($fw['platform_family'] ?? '') . ' ' . ($fw['platform_os_version'] ?? '')) ?: null,
                         'backup' => $fw['backup'] === null ? null : array_intersect_key($fw['backup'], array_flip(['id', 'created_at', 'uploaded_at', 'validated', 'validation_error']))];
            db()->prepare('UPDATE onboarding_rows SET baseline_json = ? WHERE id = ?')->execute([json_encode($baseline), (int)$row['id']]);
            $n++;
        }
        return $n;
    }

    /** The stored evidence about one firewall: its row, latest backup and latest exposure assessment. */
    function ob_firewall_evidence(int $firewallId): ?array {
        $s = db()->prepare('SELECT id, hostname, customer_id, site_id, agent_version, last_checkin, platform_family, platform_os_version,
                                   platform_verified_at, updates_available, current_version, available_version, last_update_check,
                                   carp_enabled, carp_state, carp_sync_status, ha_peer_firewall_id, lan_network, lan_netmask
                              FROM firewalls WHERE id = ?');
        $s->execute([$firewallId]);
        $fw = $s->fetch(PDO::FETCH_ASSOC);
        if (!$fw) {
            return null;
        }
        $b = db()->prepare('SELECT id, created_at, uploaded_at, validated, validation_error FROM backups WHERE firewall_id = ? ORDER BY id DESC LIMIT 1');
        $b->execute([$firewallId]);
        $fw['backup'] = $b->fetch(PDO::FETCH_ASSOC) ?: null;
        $e = db()->prepare('SELECT score, band, findings, computed_at FROM exposure_assessments WHERE firewall_id = ? ORDER BY id DESC LIMIT 1');
        $e->execute([$firewallId]);
        $fw['exposure'] = $e->fetch(PDO::FETCH_ASSOC) ?: null;
        return $fw;
    }

    /** "a.b.c.d/n" from the agent's lan_network and lan_netmask (bits or dotted), or null. */
    function ob_firewall_lan(array $fw): ?string {
        $net = trim((string)($fw['lan_network'] ?? ''));
        if ($net === '') {
            return null;
        }
        if (str_contains($net, '/')) {
            return vpn_cidr_norm($net);
        }
        $mask = trim((string)($fw['lan_netmask'] ?? ''));
        if (ctype_digit($mask)) {
            return vpn_cidr_norm($net . '/' . $mask);
        }
        if (filter_var($mask, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return vpn_cidr_norm($net . '/' . substr_count(decbin((int)sprintf('%u', ip2long($mask))), '1'));
        }
        return null;
    }
}

if (!function_exists('ob_first_day_report')) {
    /**
     * The first-day report of a batch: stale firmware, backup quality, management exposure, HA health, conflicting
     * address space within each customer, and missing evidence. Read-only.
     */
    function ob_first_day_report(int $batchId): array {
        $rows = array_values(array_filter(ob_batch_rows($batchId), fn($r) => in_array($r['status'], ['valid', 'applied', 'unchanged'], true)));
        $report = ['generated_at' => date('Y-m-d H:i:s'), 'firewalls' => 0, 'firmware' => [], 'backups' => [], 'exposure' => [],
                   'ha' => [], 'address_conflicts' => ob_address_conflicts($rows), 'missing_evidence' => []];
        $seen = [];
        foreach ($rows as $r) {
            $id = (int)$r['firewall_id'];
            if ($id === 0 || isset($seen[$id]) || ($fw = ob_firewall_evidence($id)) === null) {
                continue;
            }
            $seen[$id] = true;
            $host = (string)$fw['hostname'];
            $report['firmware'][] = ['firewall' => $host] + ob_judge_firmware($fw);
            $report['backups'][] = ['firewall' => $host] + ob_judge_backup($fw['backup']);
            $report['exposure'][] = ['firewall' => $host] + ob_judge_exposure($fw['exposure']);
            if ((int)$fw['carp_enabled'] === 1) {
                $report['ha'][] = ['firewall' => $host] + ob_judge_ha($fw);
            }
            $missing = ob_missing_evidence($fw);
            if ($missing) {
                $report['missing_evidence'][] = ['firewall' => $host, 'level' => 'warning', 'text' => 'Missing: ' . implode('; ', $missing)];
            }
        }
        $report['firewalls'] = count($seen);
        return $report;
    }

    function ob_age_days(?string $ts): ?int {
        $t = $ts ? strtotime($ts) : false;
        return $t === false ? null : (int)floor((time() - $t) / 86400);
    }

    function ob_judge_firmware(array $fw): array {
        if ((int)$fw['updates_available'] === 1) {
            return ['level' => 'warning', 'text' => sprintf('Updates available (%s -> %s)', $fw['current_version'] ?: 'current', $fw['available_version'] ?: 'newer')];
        }
        $age = ob_age_days($fw['last_update_check']);
        if ($age === null) {
            return ['level' => 'unknown', 'text' => 'Never checked for updates'];
        }
        return $age > 7 ? ['level' => 'warning', 'text' => "Last update check {$age} days ago"] : ['level' => 'ok', 'text' => 'Up to date at the last check'];
    }

    function ob_judge_backup(?array $b): array {
        if ($b === null) {
            return ['level' => 'danger', 'text' => 'No configuration backup stored'];
        }
        if ((int)$b['validated'] !== 1) {
            return ['level' => 'danger', 'text' => 'The latest backup did not parse' . ($b['validation_error'] ? ': ' . $b['validation_error'] : '')];
        }
        $age = ob_age_days($b['uploaded_at'] ?: $b['created_at']);
        if ($age === null || $age > 7) {
            return ['level' => 'warning', 'text' => 'The latest backup parsed but is ' . ($age === null ? 'of unknown age' : "{$age} days old")];
        }
        return ['level' => 'ok', 'text' => "Latest backup parsed, {$age} day(s) old"];
    }

    function ob_judge_exposure(?array $a): array {
        if ($a === null) {
            return ['level' => 'unknown', 'text' => 'Not assessed yet (Security Center > Exposure)'];
        }
        $findings = json_decode((string)$a['findings'], true)['findings'] ?? [];
        $mgmt = array_values(array_filter($findings, fn($f) => in_array($f['key'] ?? '', OB_MGMT_FINDINGS, true)));
        if ($mgmt) {
            return ['level' => 'danger', 'text' => implode('; ', array_map(fn($f) => (string)$f['title'], $mgmt))];
        }
        return ['level' => 'ok', 'text' => 'No management exposure found at the assessment of ' . $a['computed_at']];
    }

    function ob_judge_ha(array $fw): array {
        $peer = $fw['ha_peer_firewall_id'] === null ? null : ob_firewall_evidence((int)$fw['ha_peer_firewall_id']);
        if ($peer === null) {
            return ['level' => 'warning', 'text' => 'CARP is enabled but the HA partner is not identified'];
        }
        if (strtoupper((string)$fw['carp_state']) === 'MASTER' && strtoupper((string)$peer['carp_state']) === 'MASTER') {
            return ['level' => 'danger', 'text' => 'Both members report MASTER (split brain)'];
        }
        $sync = strtolower((string)$fw['carp_sync_status']);
        if ($sync !== '' && !in_array($sync, ['ok', 'synced', 'in_sync', 'enabled'], true)) {
            return ['level' => 'warning', 'text' => 'Configuration sync status: ' . $fw['carp_sync_status']];
        }
        return ['level' => 'ok', 'text' => sprintf('%s, partner %s is %s', $fw['carp_state'] ?: 'state unknown', $peer['hostname'], $peer['carp_state'] ?: 'unknown')];
    }

    function ob_missing_evidence(array $fw): array {
        $m = [];
        if ($fw['backup'] === null) {
            $m[] = 'configuration backup';
        }
        $age = ob_age_days($fw['last_checkin']);
        if ($age === null || strtotime((string)$fw['last_checkin']) < time() - 86400) {
            $m[] = 'agent check-in in the last 24 hours';
        }
        if ($fw['exposure'] === null) {
            $m[] = 'exposure assessment';
        }
        if (empty($fw['platform_verified_at'])) {
            $m[] = 'verified platform detection';
        }
        if (empty($fw['agent_version'])) {
            $m[] = 'agent version';
        }
        return $m;
    }
}

if (!function_exists('ob_address_conflicts')) {
    /**
     * Overlapping LAN networks between different sites of the same customer. The batch's rows (declared lan_subnet
     * and their firewalls' reported LAN) are compared with each other and with the customer's other firewalls.
     * Identical private networks at two different customers are normal and never reported.
     */
    function ob_address_conflicts(array $rows): array {
        $nets = [];
        foreach ($rows as $r) {
            $cust = $r['customer_id'] !== null ? 'c' . (int)$r['customer_id'] : 'new:' . ob_name_lower((string)$r['customer_name']);
            $site = $r['site_id'] !== null ? 's' . (int)$r['site_id'] : 'new:' . ob_name_lower((string)$r['site_name']);
            if ($r['lan_subnet']) {
                $nets[$cust][] = ['site' => $site, 'label' => $r['site_name'] . ' (declared, line ' . $r['line_no'] . ')', 'net' => $r['lan_subnet'], 'fw' => null];
            }
            if ($r['customer_id'] !== null && !isset($nets[$cust]['_loaded'])) {
                $nets[$cust]['_loaded'] = true;
                foreach (ob_customer_firewall_lans((int)$r['customer_id']) as $n) {
                    $nets[$cust][] = $n;
                }
            }
            if ($r['firewall_id'] !== null && ($fw = ob_firewall_evidence((int)$r['firewall_id'])) !== null && ($lan = ob_firewall_lan($fw)) !== null) {
                $nets[$cust][] = ['site' => $site, 'label' => $r['site_name'] . ' / ' . $fw['hostname'], 'net' => $lan, 'fw' => (int)$fw['id']];
            }
        }
        $out = [];
        foreach ($nets as $list) {
            unset($list['_loaded']);
            $out = array_merge($out, ob_overlaps(array_values($list)));
        }
        return $out;
    }

    function ob_customer_firewall_lans(int $customerId): array {
        $s = db()->prepare('SELECT f.id, f.hostname, f.site_id, f.lan_network, f.lan_netmask, s.name AS site_name FROM firewalls f
                              LEFT JOIN sites s ON s.id = f.site_id WHERE f.customer_id = ?');
        $s->execute([$customerId]);
        $out = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $fw) {
            $lan = ob_firewall_lan($fw);
            if ($lan !== null) {
                $out[] = ['site' => $fw['site_id'] === null ? 'none' : 's' . (int)$fw['site_id'],
                          'label' => ($fw['site_name'] ?? 'no site') . ' / ' . $fw['hostname'], 'net' => $lan, 'fw' => (int)$fw['id']];
            }
        }
        return $out;
    }

    /** Pairs from different sites whose networks overlap (each pair once; the same firewall twice is not a pair). */
    function ob_overlaps(array $list): array {
        $out = $seen = [];
        $n = count($list);
        for ($i = 0; $i < $n; $i++) {
            for ($j = $i + 1; $j < $n; $j++) {
                $a = $list[$i];
                $b = $list[$j];
                $same = $a['site'] === $b['site'] || ($a['fw'] !== null && $a['fw'] === $b['fw']);
                $key = min($a['label'], $b['label']) . '|' . max($a['label'], $b['label']);
                if ($same || isset($seen[$key]) || !vpn_cidr_overlap($a['net'], $b['net'])) {
                    continue;
                }
                $seen[$key] = true;
                $out[] = ['level' => 'danger', 'text' => "{$a['label']} {$a['net']} overlaps {$b['label']} {$b['net']}"];
            }
        }
        return $out;
    }
}

if (!function_exists('ob_permission_preview')) {
    /**
     * Who will be able to see and act on each customer of the batch once it is applied: administrators, staff without
     * a customer scope, and staff scoped to that customer. A new customer is visible to unrestricted staff only.
     *
     * @return array<int, array{customer:string, users:array}>
     */
    function ob_permission_preview(array $rows): array {
        $users = db()->query("SELECT u.id, u.username, u.role, (SELECT COUNT(*) FROM user_customer_scopes s WHERE s.user_id = u.id) AS scoped
                                FROM users u WHERE u.is_active = 1 AND u.role IN ('admin','technician','readonly') ORDER BY u.username")->fetchAll(PDO::FETCH_ASSOC);
        $out = [];
        foreach ($rows as $r) {
            $label = (string)$r['customer_name'];
            if (isset($out[$label]) || !in_array($r['status'], ['valid', 'applied', 'unchanged'], true)) {
                continue;
            }
            $cid = $r['customer_id'] === null ? null : (int)$r['customer_id'];
            $who = [];
            foreach ($users as $u) {
                $basis = ob_user_basis($u, $cid);
                if ($basis !== null) {
                    $who[] = ['username' => $u['username'], 'role' => role_label($u['role']), 'basis' => $basis,
                              'can_change' => in_array($u['role'], ['admin', 'technician'], true)];
                }
            }
            $out[$label] = ['customer' => $label, 'new' => $cid === null, 'users' => $who];
        }
        return array_values($out);
    }

    function ob_user_basis(array $u, ?int $customerId): ?string {
        if ($u['role'] === 'admin') {
            return 'administrator (every customer)';
        }
        if ((int)$u['scoped'] === 0) {
            return 'no customer scope (every customer)';
        }
        if ($customerId === null) {
            return null;
        }
        $s = db()->prepare('SELECT 1 FROM user_customer_scopes WHERE user_id = ? AND customer_id = ?');
        $s->execute([(int)$u['id'], $customerId]);
        return $s->fetchColumn() ? 'scoped to this customer' : null;
    }
}

if (!function_exists('ob_blueprint_save')) {
    /**
     * Create a blueprint. Addressing is a LAN template with {site_index} (1-254); each exception line is
     * "name,protocol,port,source" with protocol tcp or udp, a port or range, and a source network, "any" or {site_lan}.
     *
     * @return array{ok:bool, error:string, id?:int}
     */
    function ob_blueprint_save(array $in): array {
        $name = trim((string)($in['name'] ?? ''));
        $cid = (int)($in['customer_id'] ?? 0);
        if ($name === '' || mb_strlen($name) > 100 || preg_match('/[\x00-\x1F\x7F]/', $name)) {
            return ['ok' => false, 'error' => 'A name of 1 to 100 characters is required.'];
        }
        if ($cid === 0 ? scope_customer_ids() !== null : (!scope_can_customer($cid) || customer_get($cid) === null)) {
            return ['ok' => false, 'error' => 'Customer not found.'];
        }
        $addressing = trim((string)($in['addressing'] ?? ''));
        if ($addressing !== '' && ob_render_lan($addressing, 1) === null) {
            return ['ok' => false, 'error' => 'Addressing must be an IPv4 network template such as 10.20.{site_index}.0/24.'];
        }
        $ex = ob_parse_exceptions((string)($in['exceptions'] ?? ''));
        if (!$ex['ok']) {
            return ['ok' => false, 'error' => $ex['error']];
        }
        try {
            db()->prepare('INSERT INTO onboarding_blueprints (name, customer_id, description, addressing, exceptions_json, created_by_username) VALUES (?,?,?,?,?,?)')
                ->execute([$name, $cid ?: null, mb_substr(trim((string)($in['description'] ?? '')), 0, 255), $addressing ?: null,
                           json_encode($ex['items']), $_SESSION['username'] ?? audit_cli_username()]);
        } catch (PDOException $e) {
            return ['ok' => false, 'error' => 'A blueprint with that name already exists for this customer.'];
        }
        $id = (int)db()->lastInsertId();
        audit_log('onboarding.blueprint.create', ['object_type' => 'onboarding_blueprint', 'object_id' => (string)$id, 'customer_id' => $cid ?: null,
            'message' => "Blueprint created: {$name}"]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }

    /** @return array{ok:bool, error:string, items:array} */
    function ob_parse_exceptions(string $text): array {
        $items = [];
        foreach (preg_split('/\r\n|\r|\n/', trim($text)) ?: [] as $n => $line) {
            if (trim($line) === '') {
                continue;
            }
            $p = array_map('trim', explode(',', $line));
            $ok = count($p) === 4 && preg_match('/^[A-Za-z0-9 ._-]{1,60}$/', $p[0]) && in_array(strtolower($p[1]), ['tcp', 'udp'], true)
                && preg_match('/^([1-9]\d{0,4})(-([1-9]\d{0,4}))?$/', $p[2], $m) && (int)$m[1] <= 65535 && (!isset($m[3]) || ((int)$m[3] <= 65535 && (int)$m[3] >= (int)$m[1]))
                && ($p[3] === 'any' || $p[3] === '{site_lan}' || vpn_cidr($p[3]) !== null);
            if (!$ok) {
                return ['ok' => false, 'error' => 'Exception line ' . ($n + 1) . ' must be name,tcp|udp,port or range,source (a network, any or {site_lan}).', 'items' => []];
            }
            $items[] = ['name' => $p[0], 'protocol' => strtolower($p[1]), 'port' => $p[2], 'source' => $p[3]];
        }
        if (count($items) > OB_BLUEPRINT_MAX_EXCEPTIONS) {
            return ['ok' => false, 'error' => 'At most ' . OB_BLUEPRINT_MAX_EXCEPTIONS . ' exceptions.', 'items' => []];
        }
        return ['ok' => true, 'error' => '', 'items' => $items];
    }

    /** The template with {site_index} replaced, when the result is an IPv4 network. */
    function ob_render_lan(string $template, int $siteIndex): ?string {
        if (!preg_match('/^[0-9.\/]*(\{site_index\}[0-9.\/]*)*$/', $template) || $siteIndex < 1 || $siteIndex > 254) {
            return null;
        }
        $net = str_replace('{site_index}', (string)$siteIndex, $template);
        return str_contains($net, '/') ? vpn_cidr_norm($net) : null;
    }

    function ob_blueprint_get(int $id): ?array {
        foreach (ob_blueprints_visible() as $b) {
            if ((int)$b['id'] === $id) {
                return $b;
            }
        }
        return null;
    }

    function ob_blueprint_delete(int $id): array {
        $b = ob_blueprint_get($id);
        if ($b === null) {
            return ['ok' => false, 'error' => 'Blueprint not found.'];
        }
        db()->prepare('DELETE FROM onboarding_blueprints WHERE id = ?')->execute([$id]);
        db()->prepare('UPDATE onboarding_batches SET blueprint_id = NULL WHERE blueprint_id = ?')->execute([$id]);
        audit_log('onboarding.blueprint.delete', ['object_type' => 'onboarding_blueprint', 'object_id' => (string)$id,
            'customer_id' => $b['customer_id'] === null ? null : (int)$b['customer_id'], 'message' => 'Blueprint deleted: ' . $b['name']]);
        return ['ok' => true, 'error' => ''];
    }

    /**
     * Render blueprints against a batch: each row with a blueprint (its own, else the batch's) gets its site's LAN
     * (the n-th site of that customer in the batch) and the service exceptions with {site_lan} filled in. Preview
     * only: nothing is stored or pushed.
     */
    function ob_blueprint_preview(array $batch, array $rows): array {
        $out = $index = [];
        foreach ($rows as $r) {
            $bp = ob_row_blueprint($r, $batch['blueprint_id'] === null ? null : (int)$batch['blueprint_id']);
            if ($bp === null || !in_array($r['status'], ['valid', 'applied', 'unchanged'], true)) {
                continue;
            }
            $cust = ob_name_lower((string)$r['customer_name']);
            $site = ob_name_lower((string)$r['site_name']);
            $index[$cust][$site] = $index[$cust][$site] ?? count($index[$cust] ?? []) + 1;
            $lan = $bp['addressing'] ? ob_render_lan((string)$bp['addressing'], $index[$cust][$site]) : null;
            $useLan = $r['lan_subnet'] ?: $lan;
            $ex = array_map(fn($e) => $e + ['rendered_source' => $e['source'] === '{site_lan}' ? ($useLan ?? '(no LAN known)') : $e['source']],
                            json_decode((string)$bp['exceptions_json'], true) ?: []);
            $note = ($r['lan_subnet'] && $lan && $r['lan_subnet'] !== $lan) ? "The file declares {$r['lan_subnet']}; the blueprint would give {$lan}." : '';
            $out[] = ['line' => (int)$r['line_no'], 'customer' => $r['customer_name'], 'site' => $r['site_name'], 'blueprint' => $bp['name'],
                      'lan' => $lan, 'exceptions' => $ex, 'note' => $note];
        }
        return $out;
    }

    /** The row's blueprint by name, else the batch's blueprint id. */
    function ob_row_blueprint(array $r, ?int $batchBlueprintId): ?array {
        $name = ob_name_lower((string)($r['input']['blueprint'] ?? ''));
        foreach (ob_blueprints_visible() as $b) {
            $cid = $b['customer_id'] === null ? null : (int)$b['customer_id'];
            if ($cid !== null && $cid !== ($r['customer_id'] === null ? null : (int)$r['customer_id'])) {
                continue;
            }
            if (($name !== '' && ob_name_lower((string)$b['name']) === $name) || ($name === '' && $batchBlueprintId === (int)$b['id'])) {
                return $b;
            }
        }
        return null;
    }
}
