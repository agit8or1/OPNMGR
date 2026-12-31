<?php
/**
 * Firewall rules, from the newest stored configuration backup.
 *
 *   GET ?id=N                        the rules page
 *   GET ?id=N&iface=K&q=TEXT         filtered by interface and text
 *   GET ?id=N&export=csv[&iface&q]   the same rows as CSV
 *
 * Nothing here changes a firewall. The view is as current as the last backup.
 * Access matches configuration search (config.search) plus the firewall's
 * customer scope. Users who may plan policy deployments (template.manage) get
 * links to the rule editor (rules_edit.php, OPNsense and pfSense), which plans every
 * change through the policy pipeline.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/rules_viewer.php';
require_once __DIR__ . '/inc/platform/platform.php';
require_once __DIR__ . '/inc/rule_lifecycle.php';
require_permission('config.search');

$id = (int)($_GET['id'] ?? 0);
require_firewall_scope($id);
$fw = platform_firewall($id);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$param = fn(string $k, int $max) => is_string($_GET[$k] ?? null) ? substr(trim($_GET[$k]), 0, $max) : '';
$iface = $param('iface', 64);
$q = $param('q', 200);

$full = rules_viewer_load($id);
$view = $full['ok'] ? rules_viewer_filter_view($full, $iface, $q) : $full;

if ($param('export', 8) === 'csv') {
    if (!$full['ok']) {
        http_response_code(404);
        exit('No readable configuration backup');
    }
    if (function_exists('audit_log')) {
        audit_log('config.rules_export', ['object_type' => 'firewall', 'object_id' => (string)$id, 'firewall_id' => $id,
                                          'message' => 'Firewall rules exported as CSV from backup #' . (int)$full['backup']['id']]);
    }
    $name = preg_replace('/[^A-Za-z0-9._-]+/', '_', (string)$fw['hostname']) ?: 'firewall';
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="rules-' . $name . '-backup' . (int)$full['backup']['id'] . '.csv"');
    header('Cache-Control: no-store, max-age=0');
    echo rules_viewer_csv($view);
    exit;
}

/** An address/port token; an alias expands to its contents (hover and click). */
$token = function (array $t) use ($h, $full): string {
    if (!$t['alias']) {
        return '<span class="rv-token" title="' . $h($t['raw']) . '">' . $h($t['label']) . '</span>';
    }
    $a = $full['aliases'][$t['raw']];
    $members = rules_viewer_alias_members($t['raw'], $full['aliases']);
    $hover = $members ? implode(', ', array_slice($members, 0, 40)) . (count($members) > 40 ? ', …' : '')
                      : ($a['url'] !== '' ? $a['url'] : 'no entries stored in the configuration');
    $o = '<details class="rv-alias"><summary title="' . $h($a['type'] . ': ' . $hover) . '"><i class="fas fa-tag" aria-hidden="true"></i>'
       . $h($t['label']) . '</summary><div class="rv-alias-body small">';
    $o .= '<div class="text-muted">' . $h($a['type'] ?: 'alias') . ($a['description'] !== '' ? ' · ' . $h($a['description']) : '')
        . (!$a['enabled'] ? ' · disabled' : '') . '</div>';
    if ($a['content']) {
        $o .= '<ul class="list-unstyled mb-0 font-monospace">';
        foreach (array_slice($a['content'], 0, 200) as $entry) {
            $nested = isset($full['aliases'][$entry]);
            $o .= '<li>' . ($nested ? '<i class="fas fa-tag" aria-hidden="true"></i>' : '') . $h($entry) . '</li>';
        }
        if (count($a['content']) > 200) {
            $o .= '<li class="text-muted">… ' . (count($a['content']) - 200) . ' more</li>';
        }
        $o .= '</ul>';
    } elseif ($a['url'] !== '') {
        $o .= '<div class="font-monospace">' . $h($a['url']) . '</div>';
    } else {
        $o .= '<div class="text-muted">No entries are stored in the configuration (the firewall fills this alias itself).</div>';
    }
    return $o . '</div></details>';
};
$endpoint = function (array $ep) use ($token): string {
    $o = $ep['not'] ? '<span class="badge text-bg-warning" title="negated">not</span> ' : '';
    return $o . implode(' ', array_map($token, $ep['nets']));
};
$ports = function (array $ep) use ($token): string {
    return $ep['ports'] ? implode(' ', array_map($token, $ep['ports'])) : '<span class="text-muted">*</span>';
};
$actionBadge = function (string $a) use ($h): string {
    $cls = match ($a) { 'pass' => 'text-bg-success', 'block' => 'text-bg-danger', 'reject' => 'text-bg-warning', default => 'text-bg-secondary' };
    return '<span class="badge ' . $cls . '">' . $h($a) . '</span>';
};
$stateCell = function (array $r): string {
    return $r['enabled'] ? '' : ' <span class="badge text-bg-secondary">disabled</span>';
};

// Rule editor links (policy.rules_editor): OPNsense and pfSense (3.140.0), for users who may plan deployments.
$canEdit = $full['ok'] && in_array($full['platform'], ['opnsense', 'pfsense'], true) && can('template.manage');
$editRef = fn(array $r): string => $r['section'] === 'legacy' && ctype_digit($r['id']) ? 'tracker:' . $r['id'] : $r['id'];

// Rule lifecycle (inc/rule_lifecycle.php): the ownership panel of each rule, keyed by its native identity.
$canLc = $full['ok'] && can('rule.lifecycle.view');
$lcMeta = $canLc ? rlc_meta_for_firewall($id) : [];
$lcCell = function (string $kind, array $r) use ($h, $id, $lcMeta): string {
    $ref = rlc_ref((string)($r['id'] ?? ''));
    if ($ref === '' || !rlc_valid_ref($ref)) {
        return '<span class="text-muted small" title="This rule has no uuid or tracker, so it cannot carry a record">no identity</span>';
    }
    $url = '/rule_lifecycle.php?' . http_build_query(['view' => 'rule', 'id' => $id, 'kind' => $kind, 'ref' => $ref, 'section' => (string)$r['section']]);
    $m = $lcMeta[$kind . '|' . $ref . '|' . $r['section']] ?? null;
    $label = ' rule ' . (int)($r['position'] ?? 0) . ' ' . (string)($r['description'] ?? '');
    if ($m === null) {
        return '<a class="small" href="' . $h($url) . '">Ownership<span class="visually-hidden">:' . $h($label) . '</span></a>';
    }
    $due = (string)($m['review_due_on'] ?? '');
    $late = $due !== '' && $due < date('Y-m-d');
    return '<details class="rv-explain small"><summary>' . $h($m['owner_name'] ?? 'no owner') . ($late ? ' <span class="badge text-bg-danger">review overdue</span>' : '')
         . ($m['review_id'] ? ' <span class="badge text-bg-info">in review</span>' : '') . '<span class="visually-hidden">: ownership of' . $h($label) . '</span></summary>'
         . '<div>Review ' . $h($due ?: 'not set') . ' · expires ' . $h($m['expires_on'] ?? 'never') . '</div>'
         . '<div>' . $h(mb_substr((string)$m['justification'], 0, 160)) . '</div>'
         . ($m['ticket_ref'] ? '<div>Ticket ' . $h($m['ticket_ref']) . ' (reference only)</div>' : '')
         . '<div>Last use: ' . $h(rlc_last_use($id, $kind, $ref, (string)$r['section'])['text']) . '</div>'
         . '<a href="' . $h($url) . '">Record and history</a></details>';
};

$filterCount = $full['ok'] ? count($full['filter']) : 0;
$shownCount = $full['ok'] ? array_sum(array_map(fn($g) => count($g['rules']), $view['groups'])) : 0;
$options = $full['ok'] ? rules_viewer_interface_options($full) : [];
$exportQs = http_build_query(array_filter(['id' => $id, 'export' => 'csv', 'iface' => $iface, 'q' => $q], fn($v) => $v !== ''));

header('Cache-Control: no-store, max-age=0');
$page_title = 'Firewall rules';
include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/rules.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="page-header">
  <h1>Firewall rules <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions">
    <a class="btn btn-outline-secondary btn-sm" href="/firewall_details.php?id=<?= $id ?>"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the firewall</a>
    <?php if ($full['ok']): ?>
    <a class="btn btn-outline-primary btn-sm" href="/rules.php?<?= $h($exportQs) ?>"><i class="fas fa-file-csv" aria-hidden="true"></i>Export CSV</a>
    <?php if (in_array($full['platform'], ['opnsense', 'pfsense'], true)): ?>
    <a class="btn btn-outline-primary btn-sm" href="/rule_analysis.php?id=<?= $id ?>"><i class="fas fa-magnifying-glass-chart" aria-hidden="true"></i>Analyse rules</a>
    <?php endif; ?>
    <?php endif; ?>
    <?php if ($full['ok'] && can('rule.access.request')): ?>
    <a class="btn btn-outline-primary btn-sm" href="/rule_lifecycle.php?<?= $h(http_build_query(['view' => 'request', 'id' => $id])) ?>"><i class="fas fa-hourglass-half" aria-hidden="true"></i>Temporary access</a>
    <?php endif; ?>
    <?php if ($canEdit): ?>
    <a class="btn btn-primary btn-sm" href="/rules_edit.php?<?= $h(http_build_query(['id' => $id, 'op' => 'add'])) ?>"><i class="fas fa-plus" aria-hidden="true"></i>Add a rule</a>
    <?php endif; ?>
  </div>
  <p class="page-description">Filter and NAT rules, aliases resolved and interfaces named, from the newest stored configuration backup.</p>
</div>

<?php if (!$full['ok']): ?>
<div class="alert alert-warning" role="alert"><?= $h($full['error']) ?></div>
<?php else: ?>
<div class="alert alert-info" role="note" id="rv-source">
  <i class="fas fa-clock-rotate-left me-1" aria-hidden="true"></i>
  From configuration backup #<?= (int)$full['backup']['id'] ?> taken <strong><?= $h($full['backup_at']) ?></strong> <span class="text-muted">(backup time)</span>
  (<?= $h($full['platform'] === 'pfsense' ? 'pfSense' : 'OPNsense') ?>). This reflects the last backup, not the live state of the firewall:
  changes made since then are not shown.
  <?php if ($canEdit): ?>Filter rule changes are planned against this backup and reach the firewall only after approval, through the policy deployment page.<?php endif; ?>
</div>
<?php if (!empty($fw['platform_family']) && $fw['platform_family'] !== $full['platform']): ?>
<div class="alert alert-warning" role="alert">The firewall is recorded as <?= $h($fw['platform_family']) ?>, but the backup is a <?= $h($full['platform']) ?> configuration.</div>
<?php endif; ?>
<?php foreach ($full['warnings'] as $w): ?>
<div class="alert alert-warning" role="alert"><?= $h($w) ?></div>
<?php endforeach; ?>

<form method="get" action="/rules.php" class="card card-body mb-3" role="search" aria-label="Filter rules">
  <input type="hidden" name="id" value="<?= $id ?>">
  <div class="row g-2 align-items-end">
    <div class="col-sm-4 col-lg-3">
      <label class="form-label" for="rv-iface">Interface</label>
      <select class="form-select" id="rv-iface" name="iface">
        <option value="">All interfaces</option>
        <?php foreach ($options as $k => $label): ?>
        <option value="<?= $h($k) ?>"<?= $iface === (string)$k ? ' selected' : '' ?>><?= $h($label) ?><?= $k !== RULES_VIEWER_FLOATING && $label !== $k ? ' (' . $h($k) . ')' : '' ?></option>
        <?php endforeach; ?>
      </select>
    </div>
    <div class="col-sm-5 col-lg-6">
      <label class="form-label" for="rv-q">Search</label>
      <input class="form-control" id="rv-q" name="q" value="<?= $h($q) ?>" placeholder="description, address, port, alias or alias entry">
    </div>
    <div class="col-sm-3 col-lg-3 d-flex gap-2">
      <button class="btn btn-primary" type="submit"><i class="fas fa-filter" aria-hidden="true"></i>Filter</button>
      <?php if ($iface !== '' || $q !== ''): ?><a class="btn btn-outline-secondary" href="/rules.php?id=<?= $id ?>">Clear</a><?php endif; ?>
    </div>
  </div>
  <div class="small text-muted mt-2">
    <?= $shownCount ?> of <?= $filterCount ?> filter rule(s) shown ·
    <?= count($view['nat']['port_forwards']) ?> port forward(s) · <?= count($view['nat']['outbound']['rules']) ?> outbound NAT rule(s) ·
    <?= count($view['nat']['one_to_one']) ?> 1:1 NAT rule(s) · <?= count($full['aliases']) ?> alias(es)
  </div>
</form>

<h2 class="section-title">Filter rules</h2>
<p class="small text-muted">Grouped as the firewall evaluates them: floating rules first, then interface groups, then each interface. Within a group, rules are
  listed in evaluation order; OPNsense keeps current rules (MVC) and legacy rules as separate sections, labelled in the Section column.
  Disabled rules are greyed.</p>
<?php if (!$view['groups']): ?>
<div class="card card-body text-muted mb-3">No filter rules match.</div>
<?php endif; ?>
<?php foreach ($view['groups'] as $key => $g): ?>
<div class="card mb-3">
  <div class="card-header d-flex justify-content-between align-items-center">
    <h3 class="h6 mb-0"><?= $h($g['label']) ?><?= $key !== RULES_VIEWER_FLOATING && $g['label'] !== $key ? ' <span class="text-muted fw-normal">(' . $h($key) . ')</span>' : '' ?></h3>
    <span class="badge text-bg-secondary"><?= count($g['rules']) ?></span>
  </div>
  <div class="table-responsive">
  <table class="table table-sm mb-0 rv-table">
    <thead><tr>
      <th scope="col">#</th><th scope="col">Section</th><th scope="col">Action</th>
      <?php if ($key === RULES_VIEWER_FLOATING): ?><th scope="col">Interfaces</th><th scope="col">Dir</th><?php endif; ?>
      <th scope="col">Proto</th><th scope="col">Source</th><th scope="col">Port</th><th scope="col">Destination</th><th scope="col">Port</th>
      <th scope="col">Options</th><th scope="col">Description</th>
      <?php if ($canLc): ?><th scope="col">Ownership</th><?php endif; ?>
      <?php if ($canEdit): ?><th scope="col">Change</th><?php endif; ?>
    </tr></thead>
    <tbody>
    <?php foreach ($g['rules'] as $r): ?>
      <tr class="<?= $r['enabled'] ? '' : 'rv-disabled' ?>">
        <td class="text-muted"><?= (int)$r['position'] ?></td>
        <td><span class="badge text-bg-light" title="<?= $r['section'] === 'mvc' ? 'OPNsense/Firewall/Filter/rules, sequence ' . (int)$r['sequence'] : 'filter (legacy)' ?>"><?= $r['section'] === 'mvc' ? 'current' : 'legacy' ?></span></td>
        <td><?= $actionBadge($r['action']) ?><?= $stateCell($r) ?></td>
        <?php if ($key === RULES_VIEWER_FLOATING): ?><td><?= $h($r['interface_text']) ?></td><td><?= $h($r['direction']) ?></td><?php endif; ?>
        <td><?= $h($r['ipprotocol'] === 'inet' ? $r['protocol'] : $r['ipprotocol'] . ' ' . $r['protocol']) ?></td>
        <td><?= $endpoint($r['source']) ?></td>
        <td><?= $ports($r['source']) ?></td>
        <td><?= $endpoint($r['destination']) ?></td>
        <td><?= $ports($r['destination']) ?></td>
        <td class="small">
          <?= $r['log'] ? '<span class="badge text-bg-info">log</span>' : '' ?>
          <?= !$r['quick'] ? '<span class="badge text-bg-light" title="last matching rule wins">not quick</span>' : '' ?>
          <?= $r['gateway'] !== '' ? '<span class="badge text-bg-light" title="policy routing">gw ' . $h($r['gateway']) . '</span>' : '' ?>
        </td>
        <td><?= $h($r['description']) ?>
          <details class="rv-explain small"><summary>Why here<span class="visually-hidden">: rule <?= (int)$r['position'] ?> in <?= $h($g['label']) ?></span></summary><?= $h(rules_viewer_explain($r, (string)$full['platform'])) ?></details></td>
        <?php if ($canLc): ?><td><?= $lcCell('filter', $r) ?></td><?php endif; ?>
        <?php if ($canEdit): ?>
        <td class="small"><?php if ($r['id'] === '' || stripos($r['description'], '[opnmgr:') !== false): ?><span class="text-muted"><?= $r['id'] === '' ? 'no reference' : 'template' ?></span><?php else: ?>
          <a href="/rules_edit.php?<?= $h(http_build_query(['id' => $id, 'op' => 'edit', 'section' => $r['section'], 'ref' => $editRef($r)])) ?>">Change<span class="visually-hidden"> rule <?= (int)$r['position'] ?> in <?= $h($g['label']) ?></span></a><?php endif; ?></td>
        <?php endif; ?>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  </div>
  <?php if ($canEdit && $key !== RULES_VIEWER_FLOATING): ?>
  <div class="card-footer"><a class="small" href="/rules_edit.php?<?= $h(http_build_query(['id' => $id, 'op' => 'add', 'group' => $key])) ?>"><i class="fas fa-plus" aria-hidden="true"></i>Add a rule<span class="visually-hidden"> to <?= $h($g['label']) ?></span></a></div>
  <?php endif; ?>
</div>
<?php endforeach; ?>

<h2 class="section-title">NAT: port forwards</h2>
<?php if (!$view['nat']['port_forwards']): ?>
<div class="card card-body text-muted mb-3">No port forwards<?= ($iface !== '' || $q !== '') ? ' match' : '' ?>.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0 rv-table">
    <thead><tr><th scope="col">#</th><th scope="col">Interface</th><th scope="col">Proto</th><th scope="col">Source</th><th scope="col">Destination</th>
      <th scope="col">Port</th><th scope="col">Redirect to</th><th scope="col">Port</th><th scope="col">Description</th><?php if ($canLc): ?><th scope="col">Ownership</th><?php endif; ?></tr></thead>
    <tbody>
    <?php foreach ($view['nat']['port_forwards'] as $r): ?>
      <tr class="<?= $r['enabled'] ? '' : 'rv-disabled' ?>">
        <td class="text-muted"><?= (int)$r['position'] ?></td>
        <td><?= $h($r['interface_text']) ?><?= $stateCell($r) ?><?= $r['nordr'] ? ' <span class="badge text-bg-light">no redirect</span>' : '' ?></td>
        <td><?= $h($r['protocol']) ?></td>
        <td><?= $endpoint($r['source']) ?></td>
        <td><?= $endpoint($r['destination']) ?></td>
        <td><?= $ports($r['destination']) ?></td>
        <td><?= $endpoint($r['target']) ?></td>
        <td><?= $ports($r['target']) ?></td>
        <td><?= $h($r['description']) ?></td>
        <?php if ($canLc): ?><td><?= $lcCell('port_forward', $r) ?></td><?php endif; ?>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>

<h2 class="section-title">NAT: outbound</h2>
<p class="small text-muted">Mode: <strong><?= $h($full['nat']['outbound']['mode'] ?? 'not set (automatic)') ?></strong>.
  In automatic mode the firewall also generates outbound rules that are not stored in the configuration.</p>
<?php if (!$view['nat']['outbound']['rules']): ?>
<div class="card card-body text-muted mb-3">No manual outbound NAT rules<?= ($iface !== '' || $q !== '') ? ' match' : '' ?>.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0 rv-table">
    <thead><tr><th scope="col">#</th><th scope="col">Section</th><th scope="col">Interface</th><th scope="col">Proto</th><th scope="col">Source</th><th scope="col">Destination</th>
      <th scope="col">Translation</th><th scope="col">Description</th><?php if ($canLc): ?><th scope="col">Ownership</th><?php endif; ?></tr></thead>
    <tbody>
    <?php foreach ($view['nat']['outbound']['rules'] as $r): ?>
      <tr class="<?= $r['enabled'] ? '' : 'rv-disabled' ?>">
        <td class="text-muted"><?= (int)$r['position'] ?></td>
        <td><span class="badge text-bg-light"><?= $r['section'] === 'mvc' ? 'current' : 'legacy' ?></span></td>
        <td><?= $h($r['interface_text']) ?><?= $stateCell($r) ?></td>
        <td><?= $h($r['protocol']) ?></td>
        <td><?= $endpoint($r['source']) ?> <?= $r['source']['ports'] ? ': ' . $ports($r['source']) : '' ?></td>
        <td><?= $endpoint($r['destination']) ?> <?= $r['destination']['ports'] ? ': ' . $ports($r['destination']) : '' ?></td>
        <td><?= $r['nonat'] ? '<span class="badge text-bg-light">no NAT</span>' : $endpoint($r['target']) . ($r['target']['ports'] ? ': ' . $ports($r['target']) : '') ?></td>
        <td><?= $h($r['description']) ?></td>
        <?php if ($canLc): ?><td><?= $lcCell('outbound_nat', $r) ?></td><?php endif; ?>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>

<h2 class="section-title">NAT: 1:1</h2>
<?php if (!$view['nat']['one_to_one']): ?>
<div class="card card-body text-muted mb-3">No 1:1 NAT rules<?= ($iface !== '' || $q !== '') ? ' match' : '' ?>.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0 rv-table">
    <thead><tr><th scope="col">#</th><th scope="col">Interface</th><th scope="col">Type</th><th scope="col">External</th><th scope="col">Internal</th>
      <th scope="col">Destination</th><th scope="col">Description</th><?php if ($canLc): ?><th scope="col">Ownership</th><?php endif; ?></tr></thead>
    <tbody>
    <?php foreach ($view['nat']['one_to_one'] as $r): ?>
      <tr class="<?= $r['enabled'] ? '' : 'rv-disabled' ?>">
        <td class="text-muted"><?= (int)$r['position'] ?></td>
        <td><?= $h($r['interface_text']) ?><?= $stateCell($r) ?></td>
        <td><?= $h($r['type']) ?></td>
        <td class="font-monospace"><?= $h($r['external']) ?></td>
        <td><?= $endpoint($r['internal']) ?></td>
        <td><?= $endpoint($r['destination']) ?></td>
        <td><?= $h($r['description']) ?></td>
        <?php if ($canLc): ?><td><?= $lcCell('one_to_one_nat', $r) ?></td><?php endif; ?>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>

<h2 class="section-title">Aliases</h2>
<?php if (!$full['aliases']): ?>
<div class="card card-body text-muted mb-3">The configuration defines no aliases.</div>
<?php else: ?>
<div class="card mb-3"><div class="table-responsive">
  <table class="table table-sm mb-0 rv-table">
    <thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Entries</th><th scope="col">Description</th></tr></thead>
    <tbody>
    <?php foreach ($full['aliases'] as $name => $a): ?>
      <tr class="<?= $a['enabled'] ? '' : 'rv-disabled' ?>" id="alias-<?= $h(preg_replace('/[^A-Za-z0-9_-]/', '_', (string)$name)) ?>">
        <td class="font-monospace"><?= $h($name) ?></td>
        <td><?= $h($a['type']) ?></td>
        <td class="font-monospace small rv-entries"><?= $a['content'] ? $h(implode(', ', array_slice($a['content'], 0, 50))) . (count($a['content']) > 50 ? ' … (' . count($a['content']) . ')' : '') : '<span class="text-muted">' . $h($a['url'] !== '' ? $a['url'] : '—') . '</span>' ?></td>
        <td><?= $h($a['description']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div></div>
<?php endif; ?>
<?php endif; ?>

<?php include __DIR__ . '/inc/footer.php'; ?>
