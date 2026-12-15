<?php
/**
 * Dashboard layouts, preferences, favourites and templates (3.103.0).
 *
 * Everything here is presentation. A layout is a list of widget instances (type from the registry allowlist, grid
 * position and size, validated options); settings are refresh, density, summary cards, filters and the map view.
 * Validation is strict on save (unknown types, out-of-range sizes, overlaps, unknown options and over-large documents
 * are refused) and forgiving on load: a stored layout that no longer validates (an upgrade, a removed widget, a lost
 * permission) is shown without the offending parts, or replaced by the starting layout, and never rewritten unless
 * the user saves. Ownership is enforced on every call: a user can only read or change their own layouts (no IDs from
 * the request are trusted), and a filter or widget the user may no longer see is dropped when the layout is loaded.
 */

require_once __DIR__ . '/registry.php';
require_once __DIR__ . '/../scope.php';
require_once __DIR__ . '/../firewall_groups.php';

if (!function_exists('dashboard_user_id')) {
    function dashboard_user_id(): int
    {
        return (int)($_SESSION['user_id'] ?? 0);
    }

    function dashboard_roles(): array
    {
        return ['admin', 'technician', 'readonly'];
    }

    // --- validation ----------------------------------------------------------------------------------------------

    function dashboard_validate_name($name): ?string
    {
        $n = trim(preg_replace('/\s+/u', ' ', (string)$name));
        if ($n === '' || mb_strlen($n) > 64 || preg_match('/[\x00-\x1F\x7F<>]/u', $n)) {
            return null;
        }
        return $n;
    }

    /** One option value against its schema; null when invalid. */
    function dashboard_validate_option(array $schema, $v, array &$errors, string $where)
    {
        switch ($schema['type']) {
            case 'bool':
                if (is_bool($v) || $v === 0 || $v === 1 || $v === '0' || $v === '1') { return (bool)$v; }
                break;
            case 'int':
                if (is_numeric($v) && (int)$v == $v && (int)$v >= $schema['min'] && (int)$v <= $schema['max']) { return (int)$v; }
                break;
            case 'enum':
                foreach ($schema['values'] as $allowed) {
                    if ((string)$allowed === (string)$v) { return $allowed; }
                }
                break;
            case 'string':
                if (is_string($v) && mb_strlen($v) <= $schema['max'] && !preg_match('/[\x00-\x1F\x7F<>]/u', $v)) { return trim($v); }
                break;
            case 'columns':
                if (is_array($v) && count($v) <= count($schema['values'])) {
                    $out = [];
                    foreach ($v as $c) {
                        if (!in_array($c, $schema['values'], true)) { $errors[] = "{$where}: unknown column"; return null; }
                        $out[$c] = $c;
                    }
                    return array_values($out);
                }
                break;
            case 'customer':
                if (is_numeric($v) && (int)$v >= 0) {
                    if ((int)$v === 0 || scope_can_customer((int)$v)) { return (int)$v; }
                    $errors[] = "{$where}: customer not in your view";
                    return null;
                }
                break;
            case 'site':
                if (is_numeric($v) && (int)$v >= 0) {
                    if ((int)$v === 0 || dashboard_site_in_scope((int)$v)) { return (int)$v; }
                    $errors[] = "{$where}: site not in your view";
                    return null;
                }
                break;
        }
        $errors[] = "{$where}: invalid value";
        return null;
    }

    function dashboard_site_in_scope(int $siteId): bool
    {
        try {
            $q = db()->prepare('SELECT customer_id FROM sites WHERE id = ?');
            $q->execute([$siteId]);
            $c = $q->fetchColumn();
            return $c !== false && scope_can_customer($c !== null ? (int)$c : null);
        } catch (Throwable $e) {
            return false;
        }
    }

    function dashboard_validate_config(array $def, $config, array &$errors, string $where): array
    {
        if ($config instanceof stdClass) { $config = (array)$config; }   // a layout read back from storage or another layout
        if ($config === null || $config === []) { return []; }
        if (!is_array($config)) { $errors[] = "{$where}: options must be an object"; return []; }
        $out = [];
        foreach ($config as $k => $v) {
            if (!isset($def['options'][$k])) { $errors[] = "{$where}: unknown option {$k}"; continue; }
            $val = dashboard_validate_option($def['options'][$k], $v, $errors, "{$where}.{$k}");
            if ($val !== null) { $out[$k] = $val; }
        }
        return $out;
    }

    /**
     * Validate one breakpoint's items. $cols 12 (desktop) or 1 (phone: order and height only).
     * $strict false drops invalid items instead of failing (load path); $allowed limits types (permissions).
     */
    function dashboard_validate_items($items, int $cols, bool $strict, ?array $allowed, array &$errors, array &$dropped): array
    {
        $reg = dashboard_widget_registry();
        if (!is_array($items)) { $errors[] = 'Layout items must be a list'; return []; }
        if (count($items) > DASHBOARD_MAX_WIDGETS) { $errors[] = 'At most ' . DASHBOARD_MAX_WIDGETS . ' widgets'; return []; }
        $out = [];
        $ids = [];
        $cells = [];
        foreach (array_values($items) as $i => $it) {
            $where = "widget " . ($i + 1);
            $bad = function (string $msg) use (&$errors, &$dropped, $where, $it, $strict) {
                if ($strict) { $errors[] = "{$where}: {$msg}"; } else { $dropped[] = is_array($it) ? (string)($it['type'] ?? '?') : '?'; }
            };
            if (!is_array($it)) { $bad('not an object'); continue; }
            $type = (string)($it['type'] ?? '');
            $id = (string)($it['id'] ?? '');
            if (!isset($reg[$type])) { $bad('unknown widget type'); continue; }
            if ($allowed !== null && !isset($allowed[$type])) { $bad('not available to you'); continue; }
            if (!preg_match('/^[a-z0-9_-]{1,40}$/', $id) || isset($ids[$id])) { $bad('missing or duplicate id'); continue; }
            $def = $reg[$type];
            foreach (['x', 'y', 'w', 'h'] as $k) {
                if (!isset($it[$k]) || !is_numeric($it[$k]) || (int)$it[$k] != $it[$k]) { $bad("{$k} must be a whole number"); continue 2; }
            }
            [$x, $y, $w, $h] = [(int)$it['x'], (int)$it['y'], (int)$it['w'], (int)$it['h']];
            if ($cols === 1) {
                $x = 0;
                $w = 1;
            } elseif ($w < $def['minW'] || $w > $def['maxW']) { $bad("width outside {$def['minW']}-{$def['maxW']}"); continue; }
            if ($h < $def['minH'] || $h > $def['maxH']) { $bad("height outside {$def['minH']}-{$def['maxH']}"); continue; }
            if ($x < 0 || $y < 0 || $x + $w > $cols || $y + $h > DASHBOARD_MAX_ROWS) { $bad('outside the grid'); continue; }
            for ($r = $y; $r < $y + $h; $r++) {
                for ($c = $x; $c < $x + $w; $c++) {
                    if (isset($cells["{$r}:{$c}"])) { $bad('overlaps another widget'); continue 3; }
                }
            }
            $cfgErrors = [];
            $config = dashboard_validate_config($def, $it['config'] ?? [], $cfgErrors, $where);
            if ($cfgErrors && $strict) { array_push($errors, ...$cfgErrors); continue; }
            for ($r = $y; $r < $y + $h; $r++) {
                for ($c = $x; $c < $x + $w; $c++) { $cells["{$r}:{$c}"] = true; }
            }
            $ids[$id] = true;
            $item = ['id' => $id, 'type' => $type, 'x' => $x, 'y' => $y, 'w' => $w, 'h' => $h, 'config' => (object)$config];
            if (!empty($it['user_sized'])) { $item['user_sized'] = true; }
            $out[] = $item;
        }
        return $out;
    }

    /** @return array{ok:bool, errors:string[], layout:array, dropped:string[]} */
    function dashboard_validate_layout($layout, bool $strict = true, ?array $allowed = null): array
    {
        $errors = [];
        $dropped = [];
        if (!is_array($layout) || !isset($layout['lg'])) {
            return ['ok' => false, 'errors' => ['Layout must have a desktop arrangement'], 'layout' => dashboard_default_layout(), 'dropped' => []];
        }
        $lg = dashboard_validate_items($layout['lg'], DASHBOARD_COLUMNS, $strict, $allowed, $errors, $dropped);
        $sm = null;
        if (isset($layout['sm']) && $layout['sm'] !== null) {
            $sm = dashboard_validate_items($layout['sm'], 1, $strict, $allowed, $errors, $dropped);
            // The phone arrangement only orders the desktop widgets; anything else is dropped.
            $lgIds = array_column($lg, 'id');
            $sm = array_values(array_filter($sm, fn($i) => in_array($i['id'], $lgIds, true)));
        }
        $out = ['lg' => $lg, 'sm' => $sm];
        if (strlen((string)json_encode($out)) > DASHBOARD_MAX_JSON) {
            $errors[] = 'The layout is too large';
        }
        return ['ok' => !$errors, 'errors' => $errors, 'layout' => $out, 'dropped' => $dropped];
    }

    /** @return array{ok:bool, errors:string[], filters:array} filters the user may apply (checked against scope). */
    function dashboard_validate_filters($f, bool $strict = true): array
    {
        $errors = [];
        $out = [];
        if (!is_array($f)) { return ['ok' => $f === null, 'errors' => $f === null ? [] : ['Filters must be an object'], 'filters' => []]; }
        foreach ($f as $k => $v) {
            if ($v === '' || $v === null || $v === 0 || $v === '0' || $v === false) { continue; }
            switch ($k) {
                case 'customer_id':
                    if (is_numeric($v) && scope_can_customer((int)$v)) { $out[$k] = (int)$v; } else { $errors[] = 'Customer not in your view'; }
                    break;
                case 'site_id':
                    if (is_numeric($v) && dashboard_site_in_scope((int)$v)) { $out[$k] = (int)$v; } else { $errors[] = 'Site not in your view'; }
                    break;
                case 'firewall_id':
                    if (is_numeric($v) && scope_can_firewall((int)$v)) { $out[$k] = (int)$v; } else { $errors[] = 'Firewall not in your view'; }
                    break;
                case 'tag_id':
                    $ok = false;
                    if (is_numeric($v)) {
                        try { $q = db()->prepare('SELECT COUNT(*) FROM tags WHERE id = ?'); $q->execute([(int)$v]); $ok = (bool)$q->fetchColumn(); } catch (Throwable $e) {}
                    }
                    if ($ok) { $out[$k] = (int)$v; } else { $errors[] = 'Unknown tag'; }
                    break;
                case 'group_id':
                    // A firewall group the user cannot see is refused like a missing one (inc/firewall_groups.php).
                    if (is_numeric($v) && fg_get((int)$v) !== null) { $out[$k] = (int)$v; } else { $errors[] = 'Unknown group'; }
                    break;
                case 'platform':
                    if (in_array($v, ['opnsense', 'pfsense'], true)) { $out[$k] = $v; } else { $errors[] = 'Unknown platform'; }
                    break;
                case 'favorites':
                case 'problems':
                    $out[$k] = (bool)$v;
                    break;
                case 'range':
                    if (in_array($v, ['24h', '7d', '30d'], true)) { $out[$k] = $v; } else { $errors[] = 'Unknown time range'; }
                    break;
                default:
                    $errors[] = 'Unknown filter';
            }
        }
        return ['ok' => !$errors, 'errors' => $errors, 'filters' => $out];
    }

    /** @return array{ok:bool, errors:string[], settings:array} */
    function dashboard_validate_settings($s, bool $strict = true): array
    {
        $d = dashboard_default_settings();
        if ($s === null) { return ['ok' => true, 'errors' => [], 'settings' => $d]; }
        if (!is_array($s)) { return ['ok' => false, 'errors' => ['Settings must be an object'], 'settings' => $d]; }
        $errors = [];
        $out = $d;
        foreach ($s as $k => $v) {
            switch ($k) {
                case 'refresh':
                    if (in_array((int)$v, [0, 15, 30, 60, 120, 300, 900], true) && is_numeric($v)) { $out['refresh'] = (int)$v; } else { $errors[] = 'Unknown refresh interval'; }
                    break;
                case 'density':
                    if (in_array($v, ['auto', 'compact', 'standard', 'comfortable'], true)) { $out['density'] = $v; } else { $errors[] = 'Unknown density'; }
                    break;
                case 'autofit':
                    $out['autofit'] = (bool)$v;
                    break;
                case 'kpis':
                    $cat = dashboard_kpi_catalog();
                    if (!is_array($v)) { $errors[] = 'Summary cards must be an object'; break; }
                    $order = array_values(array_unique(array_filter((array)($v['order'] ?? []), fn($x) => is_string($x) && isset($cat[$x]))));
                    $hidden = array_values(array_unique(array_filter((array)($v['hidden'] ?? []), fn($x) => is_string($x) && isset($cat[$x]))));
                    if (count($order) !== count((array)($v['order'] ?? [])) || count($hidden) !== count((array)($v['hidden'] ?? []))) { $errors[] = 'Unknown summary card'; }
                    $size = in_array($v['size'] ?? 'standard', ['compact', 'standard'], true) ? ($v['size'] ?? 'standard') : 'standard';
                    $out['kpis'] = ['order' => $order ?: $d['kpis']['order'], 'hidden' => $hidden, 'size' => $size];
                    break;
                case 'filters':
                    $fv = dashboard_validate_filters($v);
                    if (!$fv['ok']) { array_push($errors, ...$fv['errors']); }
                    $out['filters'] = $fv['filters'];
                    break;
                case 'map':
                    $m = ['center' => null, 'zoom' => null];
                    if (is_array($v) && isset($v['center'], $v['zoom']) && is_array($v['center']) && count($v['center']) === 2) {
                        [$lat, $lng] = array_map('floatval', array_values($v['center']));
                        if ($lat >= -90 && $lat <= 90 && $lng >= -180 && $lng <= 180 && (int)$v['zoom'] >= 1 && (int)$v['zoom'] <= 18) {
                            $m = ['center' => [round($lat, 5), round($lng, 5)], 'zoom' => (int)$v['zoom']];
                        }
                    }
                    $out['map'] = $m;
                    break;
                default:
                    $errors[] = 'Unknown setting';
            }
        }
        return ['ok' => !$errors || !$strict, 'errors' => $errors, 'settings' => $out];
    }

    // --- starting layouts and templates --------------------------------------------------------------------------

    /** The layout a user starts from: their role's template, else the new-user template, else the built-in default. */
    /** Every template row, read once per request (the starting layout and the template list both need them). */
    function dashboard_template_rows(bool $reset = false): array
    {
        static $rows = null;
        if ($reset) { $rows = null; return []; }   // called before a write: the next read sees the new state
        if ($rows === null) {
            $rows = db()->query('SELECT * FROM dashboard_templates ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
        }
        return $rows;
    }

    function dashboard_starting_layout(?string $role = null): array
    {
        $role = $role ?? (function_exists('current_role') ? current_role() : null);
        $builtin = ['name' => 'Default', 'layout' => dashboard_default_layout(), 'settings' => dashboard_default_settings(),
                    'template_id' => null, 'template_version' => null, 'locked' => [], 'source' => 'builtin'];
        try {
            $rows = dashboard_template_rows();
            usort($rows, fn($a, $b) => [-(int)$a['new_user_default'], (int)$a['id']] <=> [-(int)$b['new_user_default'], (int)$b['id']]);
        } catch (Throwable $e) {
            return $builtin;
        }
        $pick = null;
        foreach ($rows as $t) {
            if ($role !== null && in_array($role, array_filter(explode(',', (string)$t['roles'])), true)) { $pick = $t; break; }
        }
        if (!$pick) {
            foreach ($rows as $t) {
                if ((int)$t['new_user_default'] === 1) { $pick = $t; break; }
            }
        }
        if (!$pick) { return $builtin; }
        $v = dashboard_validate_layout(json_decode((string)$pick['layout_json'], true), false);
        return ['name' => (string)$pick['name'], 'layout' => $v['layout'] ?: dashboard_default_layout(),
                'settings' => dashboard_validate_settings(json_decode((string)$pick['settings_json'], true), false)['settings'],
                'template_id' => (int)$pick['id'], 'template_version' => (int)$pick['version'],
                'locked' => array_values(array_filter((array)json_decode((string)$pick['locked_json'], true), 'is_string')), 'source' => 'template'];
    }

    // --- personal layouts ----------------------------------------------------------------------------------------

    function dashboard_layouts_list(int $uid): array
    {
        $q = db()->prepare('SELECT id, name, is_default, revision, schema_version, source_template_id, updated_at FROM dashboard_layouts WHERE user_id = ? ORDER BY name');
        $q->execute([$uid]);
        return array_map(fn($r) => ['id' => (int)$r['id'], 'name' => $r['name'], 'is_default' => (bool)$r['is_default'], 'revision' => (int)$r['revision'],
                                    'template' => $r['source_template_id'] !== null, 'updated_at' => $r['updated_at']], $q->fetchAll(PDO::FETCH_ASSOC));
    }

    /** A layout row the user owns, or null (never another user's). */
    function dashboard_layout_row(int $uid, int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM dashboard_layouts WHERE id = ? AND user_id = ?');
        $q->execute([$id, $uid]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** Locked widget ids of the template a layout was copied from (enforced on save). */
    function dashboard_layout_locks(?array $row): array
    {
        if (!$row || $row['source_template_id'] === null) { return []; }
        try {
            $q = db()->prepare('SELECT layout_json, locked_json FROM dashboard_template_versions WHERE template_id = ? AND version = ?');
            $q->execute([(int)$row['source_template_id'], (int)$row['source_template_version']]);
            $t = $q->fetch(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            return [];
        }
        if (!$t) { return []; }
        $locked = array_filter((array)json_decode((string)$t['locked_json'], true), 'is_string');
        $out = [];
        foreach ((array)(json_decode((string)$t['layout_json'], true)['lg'] ?? []) as $it) {
            if (in_array($it['id'] ?? '', $locked, true)) { $out[$it['id']] = $it; }
        }
        return $out;
    }

    /**
     * What the dashboard shows for a layout: validated against the registry and the user's permissions now.
     * Unreadable or incompatible layouts fall back to the starting layout ('recovered'), without touching the stored row.
     */
    function dashboard_layout_view(?array $row): array
    {
        $allowed = dashboard_registry_for_user();
        if ($row === null) {
            $s = dashboard_starting_layout();
            $v = dashboard_validate_layout($s['layout'], false, $allowed);
            return ['id' => 0, 'name' => $s['name'], 'builtin' => true, 'revision' => 0, 'layout' => $v['layout'], 'settings' => $s['settings'],
                    'locked' => $s['locked'], 'recovered' => false, 'suppressed' => $v['dropped']];
        }
        $layout = json_decode((string)$row['layout_json'], true);
        $settings = json_decode((string)$row['settings_json'], true);
        $recovered = false;
        $suppressed = [];
        if (!is_array($layout) || (int)$row['schema_version'] > DASHBOARD_SCHEMA_VERSION) {
            $recovered = true;
            $layout = dashboard_starting_layout()['layout'];
        }
        $v = dashboard_validate_layout($layout, false, $allowed);
        $suppressed = $v['dropped'];
        if (!$v['layout']['lg'] && $layout && !empty($layout['lg'])) {
            // Nothing usable survived (every widget unknown or not permitted): show the starting layout instead.
            $recovered = true;
            $v = dashboard_validate_layout(dashboard_starting_layout()['layout'], false, $allowed);
        }
        $sv = dashboard_validate_settings(is_array($settings) ? $settings : null, false);
        return ['id' => (int)$row['id'], 'name' => $row['name'], 'builtin' => false, 'revision' => (int)$row['revision'],
                'layout' => $v['layout'], 'settings' => $sv['settings'], 'locked' => array_keys(dashboard_layout_locks($row)),
                'recovered' => $recovered, 'suppressed' => $suppressed];
    }

    /** The layout to open: the requested one if it is the user's, else their default, else their first, else the starting layout. */
    function dashboard_layout_active(int $uid, ?int $requested = null): array
    {
        if ($requested) {
            $row = dashboard_layout_row($uid, $requested);
            if ($row) { return dashboard_layout_view($row); }
        }
        if ($requested === 0) { return dashboard_layout_view(null); }
        $q = db()->prepare('SELECT * FROM dashboard_layouts WHERE user_id = ? ORDER BY is_default DESC, id LIMIT 1');
        $q->execute([$uid]);
        $row = $q->fetch(PDO::FETCH_ASSOC);
        return dashboard_layout_view($row && (int)$row['is_default'] === 1 ? $row : null);
    }

    function dashboard_check_locks(array $locks, array $layout): array
    {
        $errors = [];
        $byId = array_column($layout['lg'], null, 'id');
        foreach ($locks as $id => $t) {
            $it = $byId[$id] ?? null;
            if (!$it || $it['type'] !== ($t['type'] ?? '') || (int)$it['x'] !== (int)$t['x'] || (int)$it['y'] !== (int)$t['y']
                || (int)$it['w'] !== (int)$t['w'] || (int)$it['h'] !== (int)$t['h']) {
                $errors[] = 'Widget "' . (dashboard_widget_registry()[$t['type'] ?? '']['name'] ?? $id) . '" is locked by the template';
            }
        }
        return $errors;
    }

    /** @return array{ok:bool, errors:string[], id:int} */
    function dashboard_layout_create(int $uid, $name, $layout, $settings, ?array $fromTemplate = null): array
    {
        $n = dashboard_validate_name($name);
        if ($n === null) { return ['ok' => false, 'errors' => ['Name: 1 to 64 characters, no < or >'], 'id' => 0]; }
        $cnt = db()->prepare('SELECT COUNT(*) FROM dashboard_layouts WHERE user_id = ?');
        $cnt->execute([$uid]);
        if ((int)$cnt->fetchColumn() >= DASHBOARD_MAX_LAYOUTS) { return ['ok' => false, 'errors' => ['At most ' . DASHBOARD_MAX_LAYOUTS . ' layouts'], 'id' => 0]; }
        $lv = dashboard_validate_layout($layout, true, dashboard_registry_for_user());
        $sv = dashboard_validate_settings($settings);
        if (!$lv['ok'] || !$sv['ok']) { return ['ok' => false, 'errors' => array_merge($lv['errors'], $sv['errors']), 'id' => 0]; }
        $dup = db()->prepare('SELECT COUNT(*) FROM dashboard_layouts WHERE user_id = ? AND name = ?');
        $dup->execute([$uid, $n]);
        if ((int)$dup->fetchColumn()) { return ['ok' => false, 'errors' => ['You already have a layout with that name'], 'id' => 0]; }
        db()->prepare('INSERT INTO dashboard_layouts (user_id, name, layout_json, settings_json, schema_version, source_template_id, source_template_version) VALUES (?,?,?,?,?,?,?)')
            ->execute([$uid, $n, json_encode($lv['layout']), json_encode($sv['settings']), DASHBOARD_SCHEMA_VERSION,
                       $fromTemplate['template_id'] ?? null, $fromTemplate['template_version'] ?? null]);
        return ['ok' => true, 'errors' => [], 'id' => (int)db()->lastInsertId()];
    }

    /** Save with optimistic concurrency: $revision must match the stored one, or the save is refused as a conflict. */
    function dashboard_layout_save(int $uid, int $id, $layout, $settings, int $revision): array
    {
        $row = dashboard_layout_row($uid, $id);
        if (!$row) { return ['ok' => false, 'errors' => ['Layout not found'], 'conflict' => false, 'revision' => 0]; }
        if ((int)$row['revision'] !== $revision) {
            return ['ok' => false, 'errors' => ['This layout was changed in another tab or browser. Reload it, or save yours under a new name.'],
                    'conflict' => true, 'revision' => (int)$row['revision']];
        }
        $lv = dashboard_validate_layout($layout, true, dashboard_registry_for_user());
        $sv = dashboard_validate_settings($settings);
        $errors = array_merge($lv['errors'], $sv['errors']);
        if ($lv['ok']) { $errors = array_merge($errors, dashboard_check_locks(dashboard_layout_locks($row), $lv['layout'])); }
        if ($errors) { return ['ok' => false, 'errors' => $errors, 'conflict' => false, 'revision' => (int)$row['revision']]; }
        $u = db()->prepare('UPDATE dashboard_layouts SET layout_json = ?, settings_json = ?, schema_version = ?, revision = revision + 1 WHERE id = ? AND user_id = ? AND revision = ?');
        $u->execute([json_encode($lv['layout']), json_encode($sv['settings']), DASHBOARD_SCHEMA_VERSION, $id, $uid, $revision]);
        if ($u->rowCount() !== 1) {
            return ['ok' => false, 'errors' => ['This layout was changed in another tab or browser.'], 'conflict' => true, 'revision' => $revision + 1];
        }
        return ['ok' => true, 'errors' => [], 'conflict' => false, 'revision' => $revision + 1];
    }

    /** Copy one of the user's layouts, or the starting layout (id 0), under a new name. */
    function dashboard_layout_duplicate(int $uid, int $id, $name): array
    {
        if ($id === 0) {
            $s = dashboard_starting_layout();
            $allowed = dashboard_registry_for_user();
            $layout = dashboard_validate_layout($s['layout'], false, $allowed)['layout'];
            return dashboard_layout_create($uid, $name, $layout, $s['settings'], $s['template_id'] ? $s : null);
        }
        $row = dashboard_layout_row($uid, $id);
        if (!$row) { return ['ok' => false, 'errors' => ['Layout not found'], 'id' => 0]; }
        $view = dashboard_layout_view($row);
        $tpl = $row['source_template_id'] !== null ? ['template_id' => (int)$row['source_template_id'], 'template_version' => (int)$row['source_template_version']] : null;
        return dashboard_layout_create($uid, $name, $view['layout'], $view['settings'], $tpl);
    }

    function dashboard_layout_rename(int $uid, int $id, $name): array
    {
        $n = dashboard_validate_name($name);
        if ($n === null) { return ['ok' => false, 'errors' => ['Name: 1 to 64 characters, no < or >']]; }
        if (!dashboard_layout_row($uid, $id)) { return ['ok' => false, 'errors' => ['Layout not found']]; }
        $dup = db()->prepare('SELECT COUNT(*) FROM dashboard_layouts WHERE user_id = ? AND name = ? AND id <> ?');
        $dup->execute([$uid, $n, $id]);
        if ((int)$dup->fetchColumn()) { return ['ok' => false, 'errors' => ['You already have a layout with that name']]; }
        db()->prepare('UPDATE dashboard_layouts SET name = ?, revision = revision + 1 WHERE id = ? AND user_id = ?')->execute([$n, $id, $uid]);
        return ['ok' => true, 'errors' => []];
    }

    function dashboard_layout_delete(int $uid, int $id): array
    {
        if ($id === 0) { return ['ok' => false, 'errors' => ['The built-in layout cannot be deleted']]; }
        $d = db()->prepare('DELETE FROM dashboard_layouts WHERE id = ? AND user_id = ?');
        $d->execute([$id, $uid]);
        return $d->rowCount() ? ['ok' => true, 'errors' => []] : ['ok' => false, 'errors' => ['Layout not found']];
    }

    /** Put a layout back to the starting layout (role template or built-in), keeping its name. */
    function dashboard_layout_reset(int $uid, int $id): array
    {
        $row = dashboard_layout_row($uid, $id);
        if (!$row) { return ['ok' => false, 'errors' => ['Layout not found'], 'revision' => 0]; }
        $s = dashboard_starting_layout();
        $layout = dashboard_validate_layout($s['layout'], false, dashboard_registry_for_user())['layout'];
        db()->prepare('UPDATE dashboard_layouts SET layout_json = ?, settings_json = ?, schema_version = ?, source_template_id = ?, source_template_version = ?, revision = revision + 1 WHERE id = ? AND user_id = ?')
            ->execute([json_encode($layout), json_encode($s['settings']), DASHBOARD_SCHEMA_VERSION, $s['template_id'], $s['template_version'], $id, $uid]);
        return ['ok' => true, 'errors' => [], 'revision' => (int)$row['revision'] + 1];
    }

    /** Make a layout the one that opens; id 0 means the starting layout. */
    function dashboard_layout_set_default(int $uid, int $id): array
    {
        if ($id !== 0 && !dashboard_layout_row($uid, $id)) { return ['ok' => false, 'errors' => ['Layout not found']]; }
        db()->prepare('UPDATE dashboard_layouts SET is_default = 0 WHERE user_id = ?')->execute([$uid]);
        if ($id !== 0) { db()->prepare('UPDATE dashboard_layouts SET is_default = 1 WHERE id = ? AND user_id = ?')->execute([$id, $uid]); }
        return ['ok' => true, 'errors' => []];
    }

    // --- preferences and favourites ------------------------------------------------------------------------------

    function dashboard_prefs_default(): array
    {
        return ['presets' => [], 'rotation' => ['layouts' => [], 'interval' => 60], 'noc' => ['large' => false, 'dim' => false, 'shift' => true, 'presentation' => false,
                'dim_from' => '', 'dim_to' => '']];
    }

    function dashboard_prefs_get(int $uid): array
    {
        $d = dashboard_prefs_default();
        try {
            $q = db()->prepare('SELECT prefs_json FROM dashboard_user_prefs WHERE user_id = ?');
            $q->execute([$uid]);
            $raw = json_decode((string)$q->fetchColumn(), true);
        } catch (Throwable $e) {
            return $d;
        }
        return is_array($raw) ? (dashboard_validate_prefs($raw, false)['prefs']) : $d;
    }

    /** @return array{ok:bool, errors:string[], prefs:array} */
    function dashboard_validate_prefs($p, bool $strict = true): array
    {
        $d = dashboard_prefs_default();
        if (!is_array($p)) { return ['ok' => false, 'errors' => ['Preferences must be an object'], 'prefs' => $d]; }
        $errors = [];
        $out = $d;
        if (isset($p['presets'])) {
            if (!is_array($p['presets']) || count($p['presets']) > 20) { $errors[] = 'At most 20 filter presets'; }
            else {
                foreach ($p['presets'] as $pr) {
                    $n = dashboard_validate_name($pr['name'] ?? '');
                    $fv = dashboard_validate_filters($pr['filters'] ?? []);
                    if ($n === null || ($strict && !$fv['ok'])) { $errors[] = 'Invalid filter preset'; continue; }
                    $out['presets'][] = ['name' => $n, 'filters' => $fv['filters']];
                }
            }
        }
        if (isset($p['rotation'])) {
            $r = $p['rotation'];
            $iv = (int)($r['interval'] ?? 60);
            if (!in_array($iv, [15, 30, 60, 120, 300, 600], true)) { $errors[] = 'Unknown rotation interval'; $iv = 60; }
            $ids = array_values(array_unique(array_map('intval', array_filter((array)($r['layouts'] ?? []), 'is_numeric'))));
            $out['rotation'] = ['layouts' => array_slice($ids, 0, DASHBOARD_MAX_LAYOUTS + 1), 'interval' => $iv];
        }
        if (isset($p['noc']) && is_array($p['noc'])) {
            foreach (['large', 'dim', 'shift', 'presentation'] as $k) {
                if (isset($p['noc'][$k])) { $out['noc'][$k] = (bool)$p['noc'][$k]; }
            }
            foreach (['dim_from', 'dim_to'] as $k) {
                $v = (string)($p['noc'][$k] ?? '');
                if ($v === '' || preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $v)) { $out['noc'][$k] = $v; } else { $errors[] = 'Dimming times must be HH:MM'; }
            }
        }
        return ['ok' => !$errors, 'errors' => $errors, 'prefs' => $out];
    }

    function dashboard_prefs_put(int $uid, $prefs): array
    {
        $v = dashboard_validate_prefs($prefs);
        if (!$v['ok']) { return $v; }
        // Rotation may only name the user's own layouts (or 0, the starting layout).
        $own = array_column(dashboard_layouts_list($uid), 'id');
        $v['prefs']['rotation']['layouts'] = array_values(array_filter($v['prefs']['rotation']['layouts'], fn($i) => $i === 0 || in_array($i, $own, true)));
        db()->prepare('INSERT INTO dashboard_user_prefs (user_id, prefs_json) VALUES (?, ?) ON DUPLICATE KEY UPDATE prefs_json = VALUES(prefs_json)')
            ->execute([$uid, json_encode($v['prefs'])]);
        return $v;
    }

    /** Favourite firewall ids the user can still see. */
    function dashboard_favorites(int $uid): array
    {
        try {
            [$w, $p] = scope_sql('f.customer_id');
            $q = db()->prepare("SELECT d.firewall_id FROM dashboard_favorites d JOIN firewalls f ON f.id = d.firewall_id WHERE d.user_id = ? AND {$w}");
            $q->execute(array_merge([$uid], $p));
            return array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
        } catch (Throwable $e) {
            return [];
        }
    }

    function dashboard_favorite_set(int $uid, int $firewallId, bool $on): array
    {
        if (!scope_can_firewall($firewallId)) { return ['ok' => false, 'errors' => ['Firewall not in your view']]; }
        if ($on) {
            $cnt = db()->prepare('SELECT COUNT(*) FROM dashboard_favorites WHERE user_id = ?');
            $cnt->execute([$uid]);
            if ((int)$cnt->fetchColumn() >= 200) { return ['ok' => false, 'errors' => ['At most 200 favourites']]; }
            db()->prepare('INSERT IGNORE INTO dashboard_favorites (user_id, firewall_id) VALUES (?, ?)')->execute([$uid, $firewallId]);
        } else {
            db()->prepare('DELETE FROM dashboard_favorites WHERE user_id = ? AND firewall_id = ?')->execute([$uid, $firewallId]);
        }
        return ['ok' => true, 'errors' => []];
    }

    // --- templates (administrators: dashboard.templates) ---------------------------------------------------------

    function dashboard_templates_list(): array
    {
        try {
            return array_map(fn($r) => ['id' => (int)$r['id'], 'name' => $r['name'], 'description' => $r['description'], 'version' => (int)$r['version'],
                                        'roles' => array_values(array_filter(explode(',', (string)$r['roles']))), 'new_user_default' => (bool)$r['new_user_default'],
                                        'locked' => array_values((array)json_decode((string)$r['locked_json'], true)), 'updated_at' => $r['updated_at'], 'updated_by' => $r['updated_by']],
                             dashboard_template_rows());
        } catch (Throwable $e) {
            return [];
        }
    }

    function dashboard_template_row(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM dashboard_templates WHERE id = ?');
        $q->execute([$id]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    /** Validate the template fields; layouts are checked against the whole registry (not the author's permissions). */
    function dashboard_template_validate(array $in): array
    {
        $errors = [];
        $name = dashboard_validate_name($in['name'] ?? '');
        if ($name === null) { $errors[] = 'Name: 1 to 64 characters, no < or >'; }
        $desc = trim((string)($in['description'] ?? ''));
        if (mb_strlen($desc) > 255 || preg_match('/[\x00-\x08\x0B-\x1F\x7F<>]/u', $desc)) { $errors[] = 'Description: up to 255 characters, no < or >'; }
        $lv = dashboard_validate_layout($in['layout'] ?? null, true, null);
        $sv = dashboard_validate_settings($in['settings'] ?? null);
        // A template is shared: it must not carry anyone's customer filters.
        $sv['settings']['filters'] = [];
        $errors = array_merge($errors, $lv['errors'], $sv['errors']);
        $ids = array_column($lv['layout']['lg'], 'id');
        $locked = array_values(array_unique(array_filter((array)($in['locked'] ?? []), fn($x) => is_string($x) && in_array($x, $ids, true))));
        $roles = array_values(array_unique(array_filter((array)($in['roles'] ?? []), fn($r) => in_array($r, dashboard_roles(), true))));
        return ['ok' => !$errors, 'errors' => $errors, 'name' => $name, 'description' => $desc, 'layout' => $lv['layout'], 'settings' => $sv['settings'],
                'locked' => $locked, 'roles' => $roles, 'new_user_default' => !empty($in['new_user_default'])];
    }

    function dashboard_template_record_version(int $id, string $actor): void
    {
        db()->prepare('INSERT INTO dashboard_template_versions (template_id, version, name, description, layout_json, settings_json, locked_json, roles, created_by)
                       SELECT id, version, name, description, layout_json, settings_json, locked_json, roles, ? FROM dashboard_templates WHERE id = ?')
            ->execute([$actor, $id]);
    }

    function dashboard_template_apply_flags(int $id, array $v): void
    {
        // One template per role, and one new-user default: the newest choice wins.
        foreach ($v['roles'] as $role) {
            foreach (db()->query('SELECT id, roles FROM dashboard_templates WHERE id <> ' . (int)$id)->fetchAll(PDO::FETCH_ASSOC) as $o) {
                $r = array_values(array_diff(array_filter(explode(',', (string)$o['roles'])), [$role]));
                db()->prepare('UPDATE dashboard_templates SET roles = ? WHERE id = ?')->execute([implode(',', $r), (int)$o['id']]);
            }
        }
        if ($v['new_user_default']) {
            db()->prepare('UPDATE dashboard_templates SET new_user_default = 0 WHERE id <> ?')->execute([$id]);
        }
    }

    function dashboard_template_create(array $in, string $actor): array
    {
        dashboard_template_rows(true);
        $v = dashboard_template_validate($in);
        if (!$v['ok']) { return ['ok' => false, 'errors' => $v['errors'], 'id' => 0]; }
        $dup = db()->prepare('SELECT COUNT(*) FROM dashboard_templates WHERE name = ?');
        $dup->execute([$v['name']]);
        if ((int)$dup->fetchColumn()) { return ['ok' => false, 'errors' => ['A template with that name exists'], 'id' => 0]; }
        db()->prepare('INSERT INTO dashboard_templates (name, description, layout_json, settings_json, locked_json, schema_version, roles, new_user_default, created_by, updated_by)
                       VALUES (?,?,?,?,?,?,?,?,?,?)')
            ->execute([$v['name'], $v['description'], json_encode($v['layout']), json_encode($v['settings']), json_encode($v['locked']), DASHBOARD_SCHEMA_VERSION,
                       implode(',', $v['roles']), $v['new_user_default'] ? 1 : 0, $actor, $actor]);
        $id = (int)db()->lastInsertId();
        dashboard_template_apply_flags($id, $v);
        dashboard_template_record_version($id, $actor);
        audit_log('dashboard.template.create', ['object_type' => 'dashboard_template', 'object_id' => $id, 'message' => "Dashboard template {$v['name']} created",
                                                'metadata' => ['roles' => $v['roles'], 'new_user_default' => $v['new_user_default'], 'locked' => count($v['locked'])]]);
        return ['ok' => true, 'errors' => [], 'id' => $id];
    }

    /** Update a template (new version). Personal copies are never changed. */
    function dashboard_template_update(int $id, array $in, string $actor): array
    {
        dashboard_template_rows(true);
        $row = dashboard_template_row($id);
        if (!$row) { return ['ok' => false, 'errors' => ['Template not found']]; }
        $v = dashboard_template_validate($in);
        if (!$v['ok']) { return ['ok' => false, 'errors' => $v['errors']]; }
        $dup = db()->prepare('SELECT COUNT(*) FROM dashboard_templates WHERE name = ? AND id <> ?');
        $dup->execute([$v['name'], $id]);
        if ((int)$dup->fetchColumn()) { return ['ok' => false, 'errors' => ['A template with that name exists']]; }
        db()->prepare('UPDATE dashboard_templates SET name = ?, description = ?, layout_json = ?, settings_json = ?, locked_json = ?, schema_version = ?, roles = ?,
                              new_user_default = ?, version = version + 1, updated_by = ? WHERE id = ?')
            ->execute([$v['name'], $v['description'], json_encode($v['layout']), json_encode($v['settings']), json_encode($v['locked']), DASHBOARD_SCHEMA_VERSION,
                       implode(',', $v['roles']), $v['new_user_default'] ? 1 : 0, $actor, $id]);
        dashboard_template_apply_flags($id, $v);
        dashboard_template_record_version($id, $actor);
        audit_log('dashboard.template.update', ['object_type' => 'dashboard_template', 'object_id' => $id, 'message' => "Dashboard template {$v['name']} updated to version " . ((int)$row['version'] + 1),
                                                'metadata' => ['roles' => $v['roles'], 'new_user_default' => $v['new_user_default'], 'locked' => count($v['locked'])]]);
        return ['ok' => true, 'errors' => []];
    }

    function dashboard_template_versions(int $id): array
    {
        $q = db()->prepare('SELECT version, name, roles, created_by, created_at FROM dashboard_template_versions WHERE template_id = ? ORDER BY version DESC LIMIT 50');
        $q->execute([$id]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /** Restore an earlier version as a new version (history is kept). */
    function dashboard_template_restore(int $id, int $version, string $actor): array
    {
        $q = db()->prepare('SELECT * FROM dashboard_template_versions WHERE template_id = ? AND version = ?');
        $q->execute([$id, $version]);
        $old = $q->fetch(PDO::FETCH_ASSOC);
        $row = dashboard_template_row($id);
        if (!$old || !$row) { return ['ok' => false, 'errors' => ['Version not found']]; }
        $r = dashboard_template_update($id, ['name' => $row['name'], 'description' => $old['description'], 'layout' => json_decode($old['layout_json'], true),
                                             'settings' => json_decode($old['settings_json'], true), 'locked' => json_decode($old['locked_json'], true),
                                             'roles' => array_filter(explode(',', (string)$row['roles'])), 'new_user_default' => (bool)$row['new_user_default']], $actor);
        if ($r['ok']) {
            audit_log('dashboard.template.restore', ['object_type' => 'dashboard_template', 'object_id' => $id, 'message' => "Dashboard template {$row['name']} restored from version {$version}"]);
        }
        return $r;
    }

    function dashboard_template_delete(int $id): array
    {
        dashboard_template_rows(true);
        $row = dashboard_template_row($id);
        if (!$row) { return ['ok' => false, 'errors' => ['Template not found']]; }
        db()->prepare('DELETE FROM dashboard_templates WHERE id = ?')->execute([$id]);
        audit_log('dashboard.template.delete', ['object_type' => 'dashboard_template', 'object_id' => $id, 'message' => "Dashboard template {$row['name']} deleted (personal copies kept)"]);
        return ['ok' => true, 'errors' => []];
    }

    /** A user copies a template into their own layouts (locked widgets travel with the copy). */
    function dashboard_template_copy(int $uid, int $id, $name): array
    {
        $row = dashboard_template_row($id);
        if (!$row) { return ['ok' => false, 'errors' => ['Template not found'], 'id' => 0]; }
        $allowed = dashboard_registry_for_user();
        $layout = dashboard_validate_layout(json_decode((string)$row['layout_json'], true), false, $allowed)['layout'];
        $locked = (array)json_decode((string)$row['locked_json'], true);
        $have = array_column($layout['lg'], 'id');
        // A locked widget the user may not see cannot be kept in place, so their copy is not bound by that lock.
        $tpl = array_diff($locked, $have) ? null : ['template_id' => $id, 'template_version' => (int)$row['version']];
        return dashboard_layout_create($uid, $name, $layout, dashboard_validate_settings(json_decode((string)$row['settings_json'], true), false)['settings'], $tpl);
    }
}
