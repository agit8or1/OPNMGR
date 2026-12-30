<?php
/**
 * Firewall lifecycle (roadmap lifecycle.capacity, docs/LIFECYCLE_CAPACITY.md): model, serial, support, licence,
 * warranty, firmware and hardware end-of-life per firewall.
 *
 * Nothing is looked up online. Every date carries where it came from (source_ref: a contract, an invoice, a vendor
 * document title or URL) and when that source was checked (source_date). Two origins:
 *   - lifecycle_dates: entered for one firewall. is_override = 1 marks a manual override that wins over the catalog.
 *   - lifecycle_catalog: end-of-life entries staff record once from a vendor document and that apply to every matching
 *     firewall (firmware: platform family + version series; hardware: model). Empty on a fresh install: no vendor date
 *     is shipped, because none could be verified here.
 * The effective date per kind: manual override, else the most specific catalog match, else the manual entry.
 *
 * Renewal alerts: lifecycle.expiring through the incident engine, opt-in per firewall and kind (alert policy threshold
 * = days before the date); nothing is raised on a fresh install.
 */

require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/audit.php';

if (!function_exists('lifecycle_kinds')) {
    function lifecycle_kinds(): array {
        return ['support' => 'Support contract', 'license' => 'Licence / subscription', 'warranty' => 'Hardware warranty',
                'firmware_eol' => 'Firmware end of life', 'hardware_eol' => 'Hardware end of life'];
    }
}

if (!function_exists('lifecycle_version_matches')) {
    /** "25.1" matches 25.1, 25.1.3, 25.1_2; not 25.10. Case-insensitive, leading "v" ignored. */
    function lifecycle_version_matches(string $version, string $prefix): bool {
        $v = ltrim(strtolower(trim($version)), 'v'); $p = ltrim(strtolower(trim($prefix)), 'v');
        if ($p === '' || $v === '') { return false; }
        if ($v === $p) { return true; }
        return str_starts_with($v, $p) && in_array($v[strlen($p)], ['.', '_', '-', ' '], true);
    }
}

if (!function_exists('lifecycle_resolve')) {
    /**
     * Effective date per kind. Pure.
     * @param array $manual  rows of lifecycle_dates for the firewall
     * @param array $catalog rows of lifecycle_catalog
     * @param array $fw      platform_family, version (firmware version string), model
     * @return array<string, array{ends_on:string, source_ref:string, source_date:string, origin:string, days_left:int}>
     */
    function lifecycle_resolve(array $manual, array $catalog, array $fw, int $now): array {
        $out = [];
        $byKind = [];
        foreach ($manual as $m) { $byKind[$m['kind']] = $m; }
        $best = [];
        foreach ($catalog as $c) {
            $score = 0;
            if ($c['kind'] === 'firmware_eol') {
                if (strcasecmp((string)$c['platform_family'], (string)($fw['platform_family'] ?? '')) !== 0) { continue; }
                if (!lifecycle_version_matches((string)($fw['version'] ?? ''), (string)$c['version_prefix'])) { continue; }
                $score = strlen((string)$c['version_prefix']);
            } elseif ($c['kind'] === 'hardware_eol') {
                if ((string)$c['model'] === '' || strcasecmp(trim((string)$c['model']), trim((string)($fw['model'] ?? ''))) !== 0) { continue; }
                $score = 1;
            }
            if (!isset($best[$c['kind']]) || $score > $best[$c['kind']][0]) { $best[$c['kind']] = [$score, $c]; }
        }
        $today = (new DateTimeImmutable('@' . $now))->setTime(0, 0);
        $mk = function (array $r, string $origin) use ($today) {
            $end = new DateTimeImmutable($r['ends_on'] . ' 00:00:00', new DateTimeZone('UTC'));
            return ['ends_on' => $r['ends_on'], 'source_ref' => (string)$r['source_ref'], 'source_date' => (string)$r['source_date'],
                    'origin' => $origin, 'days_left' => (int)floor(($end->getTimestamp() - $today->getTimestamp()) / 86400),
                    'note' => (string)($r['note'] ?? '')];
        };
        foreach (array_keys(lifecycle_kinds()) as $k) {
            $m = $byKind[$k] ?? null;
            if ($m && (int)$m['is_override'] === 1) { $out[$k] = $mk($m, 'manual override'); }
            elseif (isset($best[$k])) { $out[$k] = $mk($best[$k][1], 'catalog'); }
            elseif ($m) { $out[$k] = $mk($m, 'manual'); }
        }
        return $out;
    }
}

if (!function_exists('lifecycle_firewall')) {
    /** Lifecycle of one firewall, or null when it is missing or outside the caller's scope. */
    function lifecycle_firewall(int $fwId, int $now, ?int $userId = null, ?array $catalog = null): ?array {
        if (!scope_can_firewall($fwId, $userId)) { return null; }
        $s = db()->prepare('SELECT f.id, f.hostname, f.customer_id, f.platform_family, COALESCE(NULLIF(f.platform_os_version, \'\'), f.version) AS version,
                                   l.vendor, l.model, l.serial_ref, l.state_table_max, l.vpn_tunnel_max, l.notes
                              FROM firewalls f LEFT JOIN firewall_lifecycle l ON l.firewall_id = f.id WHERE f.id = ?');
        $s->execute([$fwId]);
        $fw = $s->fetch(PDO::FETCH_ASSOC);
        if (!$fw) { return null; }
        $m = db()->prepare('SELECT * FROM lifecycle_dates WHERE firewall_id = ? ORDER BY kind');
        $m->execute([$fwId]);
        $manual = $m->fetchAll(PDO::FETCH_ASSOC);
        $catalog ??= db()->query('SELECT * FROM lifecycle_catalog ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
        return ['firewall' => $fw, 'manual' => $manual, 'effective' => lifecycle_resolve($manual, $catalog, $fw, $now)];
    }
}

if (!function_exists('lifecycle_valid_date')) {
    function lifecycle_valid_date(string $d): bool {
        $x = DateTimeImmutable::createFromFormat('!Y-m-d', $d);
        return $x !== false && $x->format('Y-m-d') === $d;
    }
}

if (!function_exists('lifecycle_save_profile')) {
    /** Model, serial and capacity limits. The caller has checked lifecycle.manage and scope. */
    function lifecycle_save_profile(int $fwId, array $in, string $actor): array {
        $str = fn($k, $n) => ($v = trim((string)($in[$k] ?? ''))) === '' ? null : mb_substr($v, 0, $n);
        $int = function ($k) use ($in) { $v = trim((string)($in[$k] ?? '')); return $v === '' ? null : (ctype_digit($v) && (int)$v <= 100000000 ? (int)$v : false); };
        $st = $int('state_table_max'); $vpn = $int('vpn_tunnel_max');
        if ($st === false || $vpn === false) { return ['ok' => false, 'error' => 'Limits are whole numbers']; }
        db()->prepare('INSERT INTO firewall_lifecycle (firewall_id, vendor, model, serial_ref, state_table_max, vpn_tunnel_max, notes, updated_by) VALUES (?,?,?,?,?,?,?,?)
                       ON DUPLICATE KEY UPDATE vendor = VALUES(vendor), model = VALUES(model), serial_ref = VALUES(serial_ref), state_table_max = VALUES(state_table_max),
                                               vpn_tunnel_max = VALUES(vpn_tunnel_max), notes = VALUES(notes), updated_by = VALUES(updated_by)')
            ->execute([$fwId, $str('vendor', 80), $str('model', 120), $str('serial_ref', 120), $st, $vpn, $str('notes', 2000), $actor]);
        audit_log('lifecycle.profile', ['object_type' => 'firewall', 'object_id' => (string)$fwId, 'firewall_id' => $fwId, 'message' => "Lifecycle profile saved by {$actor}"]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('lifecycle_save_date')) {
    /** One dated entry with its source. @return array{ok:bool,error:string} */
    function lifecycle_save_date(int $fwId, array $in, string $actor): array {
        $kind = (string)($in['kind'] ?? '');
        $ends = trim((string)($in['ends_on'] ?? '')); $srcDate = trim((string)($in['source_date'] ?? ''));
        $src = trim((string)($in['source_ref'] ?? ''));
        if (!isset(lifecycle_kinds()[$kind])) { return ['ok' => false, 'error' => 'Unknown kind']; }
        if (!lifecycle_valid_date($ends) || !lifecycle_valid_date($srcDate)) { return ['ok' => false, 'error' => 'Dates are YYYY-MM-DD']; }
        if (mb_strlen($src) < 3) { return ['ok' => false, 'error' => 'Name the source of the date (contract, invoice, vendor document)']; }
        $override = !empty($in['is_override']) ? 1 : 0;
        db()->prepare('INSERT INTO lifecycle_dates (firewall_id, kind, ends_on, source_ref, source_date, is_override, note, updated_by) VALUES (?,?,?,?,?,?,?,?)
                       ON DUPLICATE KEY UPDATE ends_on = VALUES(ends_on), source_ref = VALUES(source_ref), source_date = VALUES(source_date),
                                               is_override = VALUES(is_override), note = VALUES(note), updated_by = VALUES(updated_by)')
            ->execute([$fwId, $kind, $ends, mb_substr($src, 0, 255), $srcDate, $override, mb_substr(trim((string)($in['note'] ?? '')), 0, 255) ?: null, $actor]);
        audit_log('lifecycle.date', ['object_type' => 'firewall', 'object_id' => (string)$fwId, 'firewall_id' => $fwId,
            'message' => "Lifecycle {$kind} set to {$ends} by {$actor}", 'metadata' => ['source' => $src, 'source_date' => $srcDate, 'override' => $override]]);
        return ['ok' => true, 'error' => ''];
    }

    function lifecycle_delete_date(int $fwId, string $kind, string $actor): bool {
        $d = db()->prepare('DELETE FROM lifecycle_dates WHERE firewall_id = ? AND kind = ?');
        $d->execute([$fwId, $kind]);
        if ($d->rowCount()) {
            audit_log('lifecycle.date_remove', ['object_type' => 'firewall', 'object_id' => (string)$fwId, 'firewall_id' => $fwId, 'message' => "Lifecycle {$kind} removed by {$actor}"]);
        }
        return $d->rowCount() > 0;
    }
}

if (!function_exists('lifecycle_catalog_add')) {
    /** A vendor end-of-life entry with its source and the date it was checked. @return array{ok:bool,error:string} */
    function lifecycle_catalog_add(array $in, string $actor): array {
        $kind = (string)($in['kind'] ?? '');
        $ends = trim((string)($in['ends_on'] ?? '')); $srcDate = trim((string)($in['source_date'] ?? '')); $src = trim((string)($in['source_ref'] ?? ''));
        if (!in_array($kind, ['firmware_eol', 'hardware_eol'], true)) { return ['ok' => false, 'error' => 'Catalog entries are firmware or hardware end of life']; }
        if (!lifecycle_valid_date($ends) || !lifecycle_valid_date($srcDate)) { return ['ok' => false, 'error' => 'Dates are YYYY-MM-DD']; }
        if (mb_strlen($src) < 3) { return ['ok' => false, 'error' => 'Name the vendor document'] ; }
        $fam = strtolower(trim((string)($in['platform_family'] ?? ''))); $pre = trim((string)($in['version_prefix'] ?? '')); $model = trim((string)($in['model'] ?? ''));
        if ($kind === 'firmware_eol' && (!in_array($fam, ['opnsense', 'pfsense'], true) || !preg_match('/^[A-Za-z0-9._-]{1,32}$/', $pre))) {
            return ['ok' => false, 'error' => 'Firmware entries need a platform (opnsense, pfsense) and a version series such as 25.1'];
        }
        if ($kind === 'hardware_eol' && ($model === '' || mb_strlen($model) > 120)) { return ['ok' => false, 'error' => 'Hardware entries need a model']; }
        db()->prepare('INSERT INTO lifecycle_catalog (kind, platform_family, version_prefix, model, ends_on, source_ref, source_date, entered_by) VALUES (?,?,?,?,?,?,?,?)')
            ->execute([$kind, $kind === 'firmware_eol' ? $fam : null, $kind === 'firmware_eol' ? $pre : null, $kind === 'hardware_eol' ? $model : null,
                       $ends, mb_substr($src, 0, 255), $srcDate, $actor]);
        audit_log('lifecycle.catalog_add', ['object_type' => 'lifecycle_catalog', 'object_id' => (string)db()->lastInsertId(),
            'message' => "Lifecycle catalog {$kind} " . ($pre ?: $model) . " = {$ends} by {$actor}", 'metadata' => ['source' => $src, 'source_date' => $srcDate]]);
        return ['ok' => true, 'error' => ''];
    }

    function lifecycle_catalog_delete(int $id, string $actor): bool {
        $d = db()->prepare('DELETE FROM lifecycle_catalog WHERE id = ?');
        $d->execute([$id]);
        if ($d->rowCount()) { audit_log('lifecycle.catalog_remove', ['object_type' => 'lifecycle_catalog', 'object_id' => (string)$id, 'message' => "Catalog entry removed by {$actor}"]); }
        return $d->rowCount() > 0;
    }
}

if (!function_exists('lifecycle_fleet')) {
    /** Effective dates for every firewall in scope, soonest first (for the list page). */
    function lifecycle_fleet(int $now): array {
        [$w, $p] = scope_sql('f.customer_id');
        $s = db()->prepare("SELECT f.id FROM firewalls f WHERE $w ORDER BY f.hostname LIMIT 2000");
        $s->execute($p);
        $rows = [];
        $catalog = db()->query('SELECT * FROM lifecycle_catalog ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
        foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $id) {
            $l = lifecycle_firewall((int)$id, $now, null, $catalog);
            if ($l) { $rows[] = $l; }
        }
        return $rows;
    }
}

if (!function_exists('lifecycle_renewals_evaluate')) {
    /**
     * Raise lifecycle.expiring for each firewall/kind whose effective date is within its opt-in threshold (days), and
     * resolve it otherwise. Read-only apart from the incident engine.
     */
    function lifecycle_renewals_evaluate(int $now, callable $raise, callable $resolve): int {
        require_once __DIR__ . '/alert_policy.php';
        try {
            $ids = db()->query('SELECT DISTINCT firewall_id FROM lifecycle_dates UNION SELECT id FROM firewalls WHERE EXISTS (SELECT 1 FROM lifecycle_catalog)')->fetchAll(PDO::FETCH_COLUMN);
        } catch (Throwable $e) {
            return 0;   // before migration 0098
        }
        $n = 0;
        $catalog = db()->query('SELECT * FROM lifecycle_catalog ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
        $open = [];
        foreach (db()->query("SELECT firewall_id, object_key FROM alert_incidents WHERE alert_type = 'lifecycle.expiring' AND status IN ('open','acknowledged')")->fetchAll(PDO::FETCH_NUM) as [$f, $k]) {
            $open[$f . '|' . $k] = true;
        }
        foreach ($ids as $fwId) {
            $l = lifecycle_firewall((int)$fwId, $now, null, $catalog);
            if (!$l) { continue; }
            foreach (array_keys(lifecycle_kinds()) as $k) {
                $days = alert_policy_opt_in_threshold('lifecycle.expiring', (int)$fwId, $k);
                $e = $l['effective'][$k] ?? null;
                if ($days !== null && $e !== null && $e['days_left'] <= $days) {
                    $raise('lifecycle.expiring', ['firewall_id' => (int)$fwId, 'object_key' => $k,
                        'title' => mb_substr(lifecycle_kinds()[$k] . ($e['days_left'] < 0 ? ' ended ' : ' ends ') . $e['ends_on'] . ': ' . $l['firewall']['hostname'], 0, 255),
                        'detail' => 'Source: ' . $e['source_ref'] . ' (checked ' . $e['source_date'] . ', ' . $e['origin'] . ')',
                        'severity' => $e['days_left'] < 0 ? 'critical' : 'warning',
                        'metadata' => ['kind' => $k, 'ends_on' => $e['ends_on'], 'days_left' => $e['days_left'], 'origin' => $e['origin']]]);
                    $n++;
                } elseif (isset($open[$fwId . '|' . $k])) {
                    $resolve('lifecycle.expiring', (int)$fwId, $k, $days === null ? 'renewal alerting is off' : 'date not within ' . (int)$days . ' days');
                }
            }
        }
        return $n;
    }
}
