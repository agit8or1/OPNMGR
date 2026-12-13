<?php
/**
 * Dashboard layouts, preferences, favourites and templates (3.103.0).
 *
 * POST application/json {csrf, action, ...}. Every action works on the signed-in user's own rows only (the user id
 * comes from the session, never from the request). Template management needs dashboard.templates and is audited.
 *
 *   list                               -> {layouts, active, templates}
 *   get {id}                           -> {layout}            id 0 = the starting layout
 *   create {name, layout, settings}    -> {id}
 *   save {id, revision, layout, settings} -> {revision} | 409 {conflict}
 *   duplicate {id, name} | rename {id, name} | delete {id} | reset {id} | set_default {id}
 *   prefs_save {prefs}                 -> {prefs}
 *   favorite {firewall_id, on}
 *   template_copy {id, name}           -> {id}               any user: copy a template into their layouts
 *   template_list | template_get {id} | template_versions {id}
 *   template_create {...} | template_update {id, ...} | template_restore {id, version} | template_delete {id}   (dashboard.templates)
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/dashboard/layouts.php';
header('Content-Type: application/json');
header('Cache-Control: no-store');
require_permission('dashboard.view');

$reply = function (array $body, int $status = 200) {
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_SLASHES);
    exit;
};
$raw = (string)file_get_contents('php://input', false, null, 0, 131073);
$in = strlen($raw) <= 131072 ? json_decode($raw, true) : null;
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !is_array($in) || !csrf_verify($in['csrf'] ?? '')) {
    $reply(['ok' => false, 'error' => 'Invalid request'], 400);
}
$uid = dashboard_user_id();
if ($uid <= 0) {
    $reply(['ok' => false, 'error' => 'Not signed in'], 401);
}
$action = (string)($in['action'] ?? '');
$id = (int)($in['id'] ?? 0);
$actor = (string)($_SESSION['username'] ?? 'unknown');
$res = fn(array $r, array $extra = []) => $reply(['ok' => $r['ok'], 'errors' => $r['errors'] ?? []] + $extra, $r['ok'] ? 200 : (!empty($r['conflict']) ? 409 : 422));

if (str_starts_with($action, 'template_') && !in_array($action, ['template_copy', 'template_list'], true)) {
    require_permission('dashboard.templates');
}

try {
    switch ($action) {
        case 'list':
            $reply(['ok' => true, 'layouts' => dashboard_layouts_list($uid), 'templates' => array_map(fn($t) => ['id' => $t['id'], 'name' => $t['name'], 'description' => $t['description']], dashboard_templates_list())]);
        case 'get':
            $reply(['ok' => true, 'layout' => dashboard_layout_active($uid, $id)]);
        case 'create':
            $r = dashboard_layout_create($uid, $in['name'] ?? '', $in['layout'] ?? null, $in['settings'] ?? null);
            if ($r['ok'] && !empty($in['make_default'])) { dashboard_layout_set_default($uid, $r['id']); }
            $res($r, ['id' => $r['id'], 'layout' => $r['ok'] ? dashboard_layout_active($uid, $r['id']) : null]);
        case 'save':
            $r = dashboard_layout_save($uid, $id, $in['layout'] ?? null, $in['settings'] ?? null, (int)($in['revision'] ?? -1));
            $res($r, ['revision' => $r['revision'], 'conflict' => $r['conflict']]);
        case 'duplicate':
            $r = dashboard_layout_duplicate($uid, $id, $in['name'] ?? '');
            $res($r, ['id' => $r['id']]);
        case 'rename':
            $res(dashboard_layout_rename($uid, $id, $in['name'] ?? ''));
        case 'delete':
            $res(dashboard_layout_delete($uid, $id));
        case 'reset':
            $r = dashboard_layout_reset($uid, $id);
            $res($r, ['layout' => $r['ok'] ? dashboard_layout_active($uid, $id) : null]);
        case 'set_default':
            $res(dashboard_layout_set_default($uid, $id));
        case 'prefs_save':
            $r = dashboard_prefs_put($uid, $in['prefs'] ?? null);
            $res($r, ['prefs' => $r['prefs']]);
        case 'favorite':
            $res(dashboard_favorite_set($uid, (int)($in['firewall_id'] ?? 0), !empty($in['on'])));
        case 'template_list':
            $reply(['ok' => true, 'templates' => can('dashboard.templates') ? dashboard_templates_list()
                : array_map(fn($t) => ['id' => $t['id'], 'name' => $t['name'], 'description' => $t['description']], dashboard_templates_list())]);
        case 'template_copy':
            $r = dashboard_template_copy($uid, $id, $in['name'] ?? '');
            $res($r, ['id' => $r['id']]);
        case 'template_get':
            $t = dashboard_template_row($id);
            $t ? $reply(['ok' => true, 'template' => ['id' => (int)$t['id'], 'name' => $t['name'], 'description' => $t['description'], 'version' => (int)$t['version'],
                                                     'layout' => json_decode($t['layout_json'], true), 'settings' => json_decode($t['settings_json'], true),
                                                     'locked' => json_decode($t['locked_json'], true), 'roles' => array_values(array_filter(explode(',', (string)$t['roles']))),
                                                     'new_user_default' => (bool)$t['new_user_default']]])
               : $reply(['ok' => false, 'errors' => ['Template not found']], 404);
        case 'template_versions':
            $reply(['ok' => true, 'versions' => dashboard_template_versions($id)]);
        case 'template_create':
            $r = dashboard_template_create($in, $actor);
            $res($r, ['id' => $r['id']]);
        case 'template_update':
            $res(dashboard_template_update($id, $in, $actor));
        case 'template_restore':
            $res(dashboard_template_restore($id, (int)($in['version'] ?? 0), $actor));
        case 'template_delete':
            $res(dashboard_template_delete($id));
        default:
            $reply(['ok' => false, 'errors' => ['Unknown action']], 400);
    }
} catch (Throwable $e) {
    error_log('dashboard_layouts: ' . $e->getMessage());
    $reply(['ok' => false, 'errors' => ['The change could not be saved']], 500);
}
