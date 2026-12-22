<?php
/**
 * Connected Applications > Customer sync (Agit8or Connect customer-directory/1, 3.138.0).
 *
 * The customer synchronisation wizard for one connection to ClientSt0r (the hub): import companies from it, offer
 * local customers to it, link existing customers, review unmapped customers and conflicts, and configure ongoing
 * (scheduled preview) synchronisation. Every row starts at Skip; decisions are previewed before they are committed;
 * importing never grants access (tenant grants stay on Connected Applications). Logic: inc/connect/directory.php.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/connect/directory.php';
require_once __DIR__ . '/inc/connect/server.php';

$action = (string)($_POST['action'] ?? '');
$need = $action === '' ? 'connect.view' : 'connect.map';   // every write here is an administrator decision (connect.map)
require_permission($need);

$id = (int)($_GET['id'] ?? $_POST['id'] ?? 0);
$steps = ['import' => 'Import from hub', 'link' => 'Link existing', 'populate' => 'Populate hub', 'unmapped' => 'Unmapped',
          'conflicts' => 'Conflicts', 'ongoing' => 'Ongoing sync'];
$step = (string)($_GET['step'] ?? $_POST['step'] ?? 'import');
$step = isset($steps[$step]) ? $step : 'import';
$pageNo = max(1, (int)($_GET['page'] ?? 1));
const DIR_PAGE_ROWS = 100;   // 3 inputs per row stays well under PHP's max_input_vars (1000)

$actor = (string)($_SESSION['username'] ?? 'unknown');
$uid = (int)($_SESSION['user_id'] ?? 0);
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$c = $id > 0 ? connect_connection($id) : null;
if (!$c) {
    http_response_code(404);
    include __DIR__ . '/inc/header.php';
    echo '<div class="alert alert-warning">Unknown connection. <a href="/connected_applications.php">Back to Connected Applications</a></div>';
    include __DIR__ . '/inc/footer.php';
    exit;
}
[$custScope, $custScopeParams] = scope_sql('id');
$scoped = db()->prepare("SELECT id, name FROM customers WHERE is_active = 1 AND {$custScope} ORDER BY name");
$scoped->execute($custScopeParams);
$scopedCustomers = $scoped->fetchAll(PDO::FETCH_KEY_PAIR);

/** The preview held for this administrator and connection (server-side, so review digests cannot be forged). */
$sess = &$_SESSION['connect_directory'][$id];
$preview = (is_array($sess) && ($sess['uid'] ?? 0) === $uid) ? $sess : null;
$notice = $_SESSION['connect_directory_flash'][$id] ?? null;
unset($_SESSION['connect_directory_flash'][$id]);
$pending = null;     // decisions waiting for confirmation (preview of changes)

/** Turn one submitted row into a decision, or null when it is not selected / not valid for that row. */
$decide = function (array $row, string $act, string $tgt) use ($scopedCustomers): ?array {
    if ($act === '' || $act === 'skip') {
        return null;
    }
    if (str_starts_with($act, 'link:')) {
        $tgt = substr($act, 5);
        $act = 'link';
    }
    $allowed = match ($row['action']) {
        'new' => ['create', 'link'],
        'rename' => $row['effective'] === 'local_authority' ? [] : ['rename', 'keep_local', 'use_remote'],
        'conflict' => $row['effective'] === 'local_authority' ? ['use_remote'] : ['keep_local', 'use_remote'],
        default => [],
    };
    if (!in_array($act, $allowed, true)) {
        return null;
    }
    $d = ['review' => $row['review'], 'action' => $act === 'rename' ? 'rename' : $act];
    if ($act === 'link') {
        $cid = preg_match('/\(#(\d+)\)\s*$/', $tgt, $m) ? (int)$m[1] : (ctype_digit($tgt) ? (int)$tgt : 0);
        if (!isset($scopedCustomers[$cid])) {
            return null;
        }
        $d['local_id'] = (string)$cid;
    }
    return $d;
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $back = "/connect_directory.php?id={$id}&step=" . rawurlencode($step);
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $notice = ['danger', 'Invalid CSRF token.'];
    } else {
        try {
            switch ($action) {
                case 'preview':
                    $p = connect_directory_preview($c, 'preview', $actor);
                    $sess = ['uid' => $uid, 'at' => $p['fetched_at'], 'rows' => $p['rows'], 'missing' => $p['missing'], 'counts' => $p['counts']];
                    $notice = ['success', 'Fetched ' . count($p['rows']) . ' customer(s) offered by ' . ($c['peer_display_name'] ?: 'the hub') . '. Nothing has changed yet.'];
                    break;
                case 'review':
                    if (!$preview) {
                        throw new RuntimeException('Fetch the preview first.');
                    }
                    $dec = [];
                    foreach ((array)($_POST['sel'] ?? []) as $i => $on) {
                        $row = $preview['rows'][(int)$i] ?? null;
                        if ($row && $on === '1' && ($d = $decide($row, (string)($_POST['act'][$i] ?? ''), trim((string)($_POST['tgt'][$i] ?? ''))))) {
                            $dec[(int)$i] = $d;
                        }
                    }
                    if (!$dec) {
                        throw new RuntimeException('No selected row has an action other than Skip.');
                    }
                    $sess['pending'] = $dec;
                    $pending = $dec;
                    break;
                case 'commit':
                    $dec = $preview['pending'] ?? null;
                    if (!$dec) {
                        throw new RuntimeException('Nothing to commit; review the changes again.');
                    }
                    $r = connect_directory_apply($id, array_values($dec), $actor);
                    $sess = null;   // the preview is stale now
                    $notice = [$r['counts']['conflict'] ? 'warning' : 'success', "Applied {$r['counts']['applied']}, conflicts {$r['counts']['conflict']}. "
                        . 'No access was granted: map customers for alerts and tickets on Connected Applications.'];
                    $_SESSION['connect_directory_results'][$id] = ['rows' => array_map(fn($k, $res) => ['label' => $preview['rows'][$k]['label'] ?? '', 'id' => $preview['rows'][$k]['id'] ?? '',
                        'outcome' => $res['outcome'], 'message' => $res['message']], array_keys($dec), $r['results'])];
                    break;
                case 'discard':
                    unset($sess['pending']);
                    break;
                case 'exports':
                    $ids = array_values(array_intersect(array_map('intval', (array)($_POST['export'] ?? [])), array_map('intval', array_keys($scopedCustomers))));
                    // Customers outside this administrator's scope keep their current selection.
                    $keep = array_diff(connect_directory_exports($id), array_map('intval', array_keys($scopedCustomers)));
                    $n = connect_directory_set_exports($id, array_merge($ids, $keep), $actor);
                    $notice = ['success', "{$n} customer(s) offered. The hub's administrator still reviews and imports them; nothing is sent until the hub asks."];
                    break;
                case 'grant_discover':
                case 'withdraw_discover':
                    $granted = array_values(array_filter(explode(' ', (string)$c['local_scopes_granted'])));
                    if ($action === 'grant_discover') {
                        if (!in_array(CONNECT_DIRECTORY_SCOPE, array_filter(explode(' ', (string)$c['peer_requested_scopes'])), true)) {
                            throw new RuntimeException('The hub did not ask for customers:discover when it paired; it has to pair again to ask.');
                        }
                        $granted = array_values(array_unique([...$granted, CONNECT_DIRECTORY_SCOPE]));
                    } else {
                        $granted = array_values(array_diff($granted, [CONNECT_DIRECTORY_SCOPE]));
                    }
                    connect_update($id, ['local_scopes_granted' => implode(' ', $granted)]);
                    connect_audit('connect.directory.' . $action, $id, ($action === 'grant_discover' ? 'customers:discover granted' : 'customers:discover withdrawn') . " by {$actor}");
                    $notice = ['success', $action === 'grant_discover' ? 'The hub may now read the customers you offer.' : 'The hub can no longer read the customer directory.'];
                    break;
                case 'schedule':
                    connect_directory_set_schedule($id, (string)($_POST['schedule'] ?? 'off'), $actor);
                    $notice = ['success', 'Schedule saved. Scheduled runs only preview; nothing is applied without you.'];
                    break;
                case 'authority':
                    connect_directory_set_authority($id, (int)($_POST['link_id'] ?? 0), (string)($_POST['authority'] ?? ''), $actor);
                    $notice = ['success', 'Name authority changed.'];
                    break;
                case 'unlink':
                    connect_directory_unlink($id, (int)($_POST['link_id'] ?? 0), $actor);
                    $notice = ['success', 'Link removed. The customer, its sites and firewalls are unchanged.'];
                    break;
                default:
                    throw new RuntimeException('Unknown action.');
            }
        } catch (Throwable $e) {
            $notice = ['danger', $e->getMessage()];
        }
    }
    if ($pending === null && !in_array($action, ['review'], true)) {
        $_SESSION['connect_directory_flash'][$id] = $notice;
        header('Location: ' . $back);
        exit;
    }
}
$preview = (is_array($sess) && ($sess['uid'] ?? 0) === $uid) ? $sess : null;
$lastResults = $_SESSION['connect_directory_results'][$id] ?? null;
unset($_SESSION['connect_directory_results'][$id]);
$c = connect_connection($id);
$links = connect_directory_links($id);
$negotiated = connect_directory_negotiated($c);
$hubMayRead = in_array(CONNECT_DIRECTORY_SCOPE, array_filter(explode(' ', (string)$c['local_scopes_granted'])), true);
$hubAsked = in_array(CONNECT_DIRECTORY_SCOPE, array_filter(explode(' ', (string)$c['peer_requested_scopes'])), true);
$peer = $c['peer_display_name'] ?: ucfirst((string)$c['peer_app_type']);
$actionLabel = ['new' => 'Not linked', 'unchanged' => 'Linked, unchanged', 'rename' => 'Renamed at the hub', 'conflict' => 'Conflict',
                'local_authority' => 'OPNManager keeps its name'];
$actionTone = ['new' => 'info', 'unchanged' => 'success', 'rename' => 'warning', 'conflict' => 'danger', 'local_authority' => 'secondary'];

/** Rows of the preview for a step, with their index in the preview. */
$rowsFor = function (string $step) use ($preview): array {
    $out = [];
    foreach ($preview['rows'] ?? [] as $i => $r) {
        $keep = match ($step) {
            'import' => true,
            'link' => $r['action'] === 'new' && $r['matches'],
            'conflicts' => in_array($r['action'], ['rename', 'conflict'], true),
            'unmapped' => $r['action'] === 'new',
            default => false,
        };
        if ($keep) {
            $out[$i] = $r;
        }
    }
    return $out;
};

include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/connected_applications.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="page-header"><h1>Customer sync: <?= $h($peer) ?></h1>
  <div class="page-actions align-items-center">
    <span class="status-badge tone-<?= $c['state'] === 'active' ? 'success' : 'warning' ?>"><?= $h(str_replace('_', ' ', $c['state'])) ?></span>
    <span class="status-badge tone-<?= $negotiated ? 'success' : 'secondary' ?>"><?= $negotiated ? 'customer-directory/1 negotiated' : 'Directory not negotiated' ?></span>
    <a class="btn btn-outline-light btn-sm" href="/connected_applications.php">Connected Applications</a>
  </div>
  <p class="page-description"><?= $h($peer) ?> is the hub: it holds the consolidated company list. Importing or linking a company here never grants
    access to alerts, tickets or firewalls; that stays a separate decision under customer mapping on Connected Applications.</p></div>
<?php if ($notice): ?><div class="alert alert-<?= $h($notice[0]) ?>"><?= $h($notice[1]) ?></div><?php endif; ?>
<?php if (!$negotiated): ?>
  <div class="alert alert-info">This connection was paired before both sides supported customer-directory/1. Run <strong>Test connection</strong> on
    Connected Applications once the hub supports it: the extension is adopted from its verified discovery.</div>
<?php endif; ?>

<ul class="nav nav-tabs mb-3">
  <?php foreach ($steps as $k => $label): ?>
    <li class="nav-item"><a class="nav-link<?= $k === $step ? ' active' : '' ?>" href="?id=<?= $id ?>&amp;step=<?= $h($k) ?>"><?= $h($label) ?></a></li>
  <?php endforeach; ?>
</ul>

<?php if ($lastResults): ?>
  <div class="card p-3 mb-3"><h2 class="h6">Result</h2>
    <table class="table table-sm mb-0"><thead><tr><th scope="col">Hub customer ID</th><th scope="col">Company name</th><th scope="col">Outcome</th><th scope="col">Detail</th></tr></thead><tbody>
    <?php foreach ($lastResults['rows'] as $r): ?>
      <tr><td><code><?= $h($r['id']) ?></code></td><td><?= $h($r['label']) ?></td>
        <td><span class="status-badge tone-<?= $r['outcome'] === 'conflict' ? 'danger' : 'success' ?>"><?= $h($r['outcome']) ?></span></td><td class="small"><?= $h($r['message']) ?></td></tr>
    <?php endforeach; ?></tbody></table></div>
<?php endif; ?>

<?php if (in_array($step, ['import', 'link', 'conflicts', 'unmapped'], true)): ?>
  <div class="card p-3 mb-3">
    <div class="d-flex flex-wrap gap-2 align-items-center">
      <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>">
        <input type="hidden" name="step" value="<?= $h($step) ?>">
        <button class="btn btn-primary btn-sm" name="action" value="preview" <?= can('connect.map') && $negotiated ? '' : 'disabled' ?>>
          <?= $preview ? 'Refresh preview' : 'Fetch preview from ' . $h($peer) ?></button></form>
      <?php if ($preview): ?>
        <span class="small text-muted">Fetched <?= $h(date('Y-m-d H:i', (int)$preview['at'])) ?>:
          <?php foreach ($preview['counts'] as $k => $n): if ($n): ?><span class="me-2"><?= $h(str_replace('_', ' ', $k)) ?> <?= (int)$n ?></span><?php endif; endforeach; ?></span>
      <?php else: ?>
        <span class="small text-muted">The hub decides which companies it offers this installation (up to 500 per batch). Nothing changes until you confirm.</span>
      <?php endif; ?>
    </div>
  </div>
<?php endif; ?>

<?php if ($pending !== null): ?>
  <div class="card p-3 mb-3 border-warning">
    <h2 class="h6">Preview of changes</h2>
    <p class="small">These changes are written only when you confirm. Each is checked again against a fresh copy of the hub's directory.</p>
    <table class="table table-sm"><thead><tr><th scope="col">Hub customer ID</th><th scope="col">Company name</th><th scope="col">Change</th></tr></thead><tbody>
    <?php foreach ($pending as $i => $d): $r = $preview['rows'][$i]; ?>
      <tr><td><code><?= $h($r['id']) ?></code></td><td><?= $h($r['label']) ?></td><td><?= $h(match ($d['action']) {
        'create' => 'New customer: "' . $r['label'] . '"',
        'link' => 'Link to existing customer "' . ($scopedCustomers[(int)$d['local_id']] ?? '#' . $d['local_id']) . '"',
        'rename' => 'Rename local customer to "' . $r['label'] . '"',
        'use_remote' => 'Resolve: take the hub\'s name "' . $r['label'] . '"',
        'keep_local' => 'Resolve: keep the local name (OPNManager becomes the name authority for this customer)',
        default => $d['action'] }) ?></td></tr>
    <?php endforeach; ?></tbody></table>
    <form method="post" class="d-flex gap-2"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>">
      <input type="hidden" name="step" value="<?= $h($step) ?>">
      <button class="btn btn-success btn-sm" name="action" value="commit">Confirm <?= count($pending) ?> change(s)</button>
      <button class="btn btn-outline-light btn-sm" name="action" value="discard">Back</button></form>
  </div>
<?php elseif (in_array($step, ['import', 'link', 'conflicts'], true) && $preview):
    $rows = $rowsFor($step);
    $pages = max(1, (int)ceil(count($rows) / DIR_PAGE_ROWS));
    $pageNo = min($pageNo, $pages);
    $rows = array_slice($rows, ($pageNo - 1) * DIR_PAGE_ROWS, DIR_PAGE_ROWS, true);
?>
  <datalist id="dir-customers"><?php foreach ($scopedCustomers as $cid => $name): ?><option value="<?= $h($name . ' (#' . $cid . ')') ?>"><?php endforeach; ?></datalist>
  <form method="post" class="card p-3 mb-3">
    <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="step" value="<?= $h($step) ?>">
    <?php if (!$rows): ?><p class="small text-muted mb-0">Nothing to show in this step.</p><?php else: ?>
    <div class="d-flex flex-wrap gap-2 align-items-center mb-2">
      <label class="small"><input type="checkbox" data-select-all> Select all on this page</label>
      <label class="small" for="bulk">Set selected to</label>
      <select id="bulk" class="form-select form-select-sm w-auto" data-bulk-action>
        <option value="">…</option><option value="skip">Skip</option><option value="create">Create new company</option>
        <option value="rename">Approve rename</option><option value="keep_local">Keep local name</option><option value="use_remote">Take hub name</option></select>
      <span class="small text-muted">Every row starts at Skip. Names are only ever suggestions: companies are never merged by name.</span>
    </div>
    <div class="table-responsive"><table class="table table-sm align-middle">
      <thead><tr><th scope="col"><span class="visually-hidden">Select</span></th><th scope="col">Source application</th><th scope="col">Source customer ID</th><th scope="col">Company name</th><th scope="col">Existing local match</th><th scope="col">Match confidence</th>
        <th scope="col">Status / conflicts</th><th scope="col">Previous sync</th><th scope="col">Proposed action</th></tr></thead><tbody>
      <?php foreach ($rows as $i => $r):
        $local = $r['local_id'] !== null ? ($scopedCustomers[(int)$r['local_id']] ?? '#' . $r['local_id']) : null; ?>
        <tr>
          <td><input type="checkbox" name="sel[<?= (int)$i ?>]" value="1" data-select-row aria-label="Select <?= $h($r['label']) ?>"></td>
          <td><?= $h($peer) ?></td><td><code><?= $h($r['id']) ?></code></td><td><?= $h($r['label']) ?></td>
          <td><?php if ($local !== null): ?>Linked: <?= $h($local) ?>
              <?php elseif ($r['matches']): foreach ($r['matches'] as $m): ?><div><?= $h($m['name']) ?> <span class="text-muted">#<?= (int)$m['customer_id'] ?></span></div><?php endforeach;
              else: ?><span class="text-muted">None</span><?php endif; ?></td>
          <td><?php if ($local !== null): ?>Stable link<?php elseif ($r['matches']): ?><?= $h(implode(', ', array_unique(array_map(fn($m) => $m['confidence'] === 'exact' ? 'same name (review)' : 'similar name (review)', $r['matches'])))) ?><?php else: ?>—<?php endif; ?></td>
          <td><span class="status-badge tone-<?= $h($actionTone[$r['effective']]) ?>"><?= $h($actionLabel[$r['effective']]) ?></span>
            <?php if ($r['action'] === 'conflict'): ?><div class="small">Renamed here (<?= $h($local) ?>) and at the hub since the last sync.</div><?php endif; ?>
            <?php if ($r['action'] === 'rename'): ?><div class="small">Was <?= $h($r['link']['last_label'] ?? '') ?></div><?php endif; ?>
            <?php if (!empty($r['name_taken'])): ?><div class="small">A customer with this name exists: link it or skip.</div><?php endif; ?></td>
          <td class="small"><?= $h($r['link']['last_synced_at'] ?? '—') ?></td>
          <td>
            <select name="act[<?= (int)$i ?>]" class="form-select form-select-sm" data-row-action aria-label="Action for <?= $h($r['label']) ?>">
              <option value="skip">Skip</option>
              <?php if ($r['action'] === 'new'): ?>
                <option value="create">Create new company</option>
                <?php foreach ($r['matches'] as $m): ?><option value="link:<?= (int)$m['customer_id'] ?>">Link to <?= $h($m['name']) ?></option><?php endforeach; ?>
                <option value="link">Link to another company…</option>
              <?php elseif ($r['action'] === 'rename' && $r['effective'] !== 'local_authority'): ?>
                <option value="rename">Approve rename</option><option value="keep_local">Keep local name</option>
              <?php elseif ($r['action'] === 'conflict'): ?>
                <?php if ($r['effective'] !== 'local_authority'): ?><option value="keep_local">Resolve: keep local name</option><?php endif; ?>
                <option value="use_remote">Resolve: take hub name</option>
              <?php endif; ?>
            </select>
            <?php if ($r['action'] === 'new'): ?><input name="tgt[<?= (int)$i ?>]" list="dir-customers" class="form-control form-control-sm mt-1" placeholder="Company to link (for Link to another)" aria-label="Company to link"><?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
    </tbody></table></div>
    <div class="d-flex gap-2 align-items-center">
      <button class="btn btn-primary btn-sm" name="action" value="review">Preview changes</button>
      <?php if ($pages > 1): ?><span class="small">Page <?= $pageNo ?> of <?= $pages ?>:
        <?php for ($p = 1; $p <= $pages; $p++): ?><a class="ms-1" href="?id=<?= $id ?>&amp;step=<?= $h($step) ?>&amp;page=<?= $p ?>"><?= $p ?></a><?php endfor; ?>
        (each page is reviewed and committed on its own)</span><?php endif; ?>
    </div>
    <?php endif; ?>
  </form>
<?php endif; ?>

<?php if ($step === 'unmapped'):
    $linkedIds = array_flip(array_map(fn($l) => (int)$l['customer_id'], $links));
    $localUnlinked = array_diff_key($scopedCustomers, $linkedIds);
    $remoteUnlinked = $rowsFor('unmapped');
?>
  <div class="row g-3">
    <div class="col-lg-4"><div class="card p-3 h-100"><h2 class="h6">At the hub, not linked here (<?= count($remoteUnlinked) ?>)</h2>
      <?php if (!$preview): ?><p class="small text-muted">Fetch the preview to see them.</p><?php endif; ?>
      <ul class="small mb-0"><?php foreach (array_slice($remoteUnlinked, 0, 200) as $r): ?><li><?= $h($r['label']) ?> <code><?= $h($r['id']) ?></code></li><?php endforeach; ?></ul>
      <?php if ($remoteUnlinked): ?><a class="small" href="?id=<?= $id ?>&amp;step=import">Decide on the Import step</a><?php endif; ?></div></div>
    <div class="col-lg-4"><div class="card p-3 h-100"><h2 class="h6">Here, not linked to the hub (<?= count($localUnlinked) ?>)</h2>
      <ul class="small mb-0"><?php foreach (array_slice($localUnlinked, 0, 200, true) as $cid => $name): ?><li><?= $h($name) ?></li><?php endforeach; ?></ul>
      <?php if ($localUnlinked): ?><a class="small" href="?id=<?= $id ?>&amp;step=populate">Offer some on the Populate step</a><?php endif; ?></div></div>
    <div class="col-lg-4"><div class="card p-3 h-100"><h2 class="h6">Linked, but no longer offered (<?= count($preview['missing'] ?? []) ?>)</h2>
      <p class="small text-muted">The hub stopped offering these, or removed them. Nothing is deleted here: absence is never treated as a deletion.</p>
      <ul class="small mb-0"><?php foreach ($preview['missing'] ?? [] as $l): ?><li><?= $h($l['customer_name'] ?? '#' . $l['customer_id']) ?> <code><?= $h($l['remote_id']) ?></code></li><?php endforeach; ?></ul></div></div>
  </div>
<?php endif; ?>

<?php if ($step === 'populate'):
    $exported = array_flip(connect_directory_exports($id));
    $hubLinked = [];
    foreach ($links as $l) {
        if ($l['authority'] === 'hub') {
            $hubLinked[(int)$l['customer_id']] = true;
        }
    }
?>
  <div class="card p-3 mb-3">
    <h2 class="h6">Offer local customers to <?= $h($peer) ?></h2>
    <p class="small">Use this when the hub starts empty, or for customers that exist only here. Only the customer's identifier and name are offered,
      and only to this connection. The hub's administrator reviews and imports them; nothing is pushed.</p>
    <p class="small mb-2">Hub may read the directory: <strong><?= $hubMayRead ? 'yes' : 'no' ?></strong>
      <?php if (can('connect.map')): ?>
      <form method="post" class="d-inline ms-2"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="step" value="populate">
        <?php if ($hubMayRead): ?><button class="btn btn-outline-danger btn-sm" name="action" value="withdraw_discover">Withdraw customers:discover</button>
        <?php elseif ($hubAsked): ?><button class="btn btn-outline-light btn-sm" name="action" value="grant_discover">Allow customers:discover</button>
        <?php else: ?><span class="text-muted">The hub did not ask for customers:discover when it paired.</span><?php endif; ?></form>
      <?php endif; ?></p>
    <form method="post"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="step" value="populate">
      <label class="small mb-2"><input type="checkbox" data-select-all> Select all</label>
      <div class="table-responsive"><table class="table table-sm"><thead><tr><th scope="col"><span class="visually-hidden">Select</span></th><th scope="col">Customer</th><th scope="col">Status</th></tr></thead><tbody>
      <?php foreach ($scopedCustomers as $cid => $name): $blocked = isset($hubLinked[$cid]); ?>
        <tr><td><input type="checkbox" name="export[]" value="<?= (int)$cid ?>" <?= isset($exported[$cid]) ? 'checked' : '' ?> <?= $blocked ? 'disabled' : 'data-select-row' ?> aria-label="Offer <?= $h($name) ?>"></td>
          <td><?= $h($name) ?></td><td class="small"><?= $blocked ? 'Came from the hub (offering it back would loop)' : (isset($exported[$cid]) ? 'Offered' : '') ?></td></tr>
      <?php endforeach; ?></tbody></table></div>
      <button class="btn btn-primary btn-sm" name="action" value="exports" <?= can('connect.map') && $negotiated ? '' : 'disabled' ?>>Save selection (at most <?= CONNECT_DIRECTORY_MAX ?>)</button>
    </form>
  </div>
<?php endif; ?>

<?php if ($step === 'ongoing'): ?>
  <div class="row g-3">
    <div class="col-lg-4"><div class="card p-3 h-100"><h2 class="h6">Scheduled preview</h2>
      <p class="small"><?= $h($peer) ?> is the authoritative directory by default. A schedule fetches its directory and records what would change;
        nothing is applied until you review it here. Deletions, merges and permission changes are never propagated.</p>
      <form method="post" class="d-flex gap-2"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="step" value="ongoing">
        <select name="schedule" class="form-select form-select-sm w-auto" aria-label="Schedule">
          <?php foreach (['off' => 'Off', 'daily' => 'Daily', 'weekly' => 'Weekly'] as $k => $v): ?><option value="<?= $k ?>" <?= $c['directory_schedule'] === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select>
        <button class="btn btn-outline-light btn-sm" name="action" value="schedule" <?= can('connect.map') ? '' : 'disabled' ?>>Save</button></form>
      <p class="small text-muted mt-2 mb-0">Last preview: <?= $h($c['directory_last_preview_at'] ?? 'never') ?></p></div></div>
    <div class="col-lg-8"><div class="card p-3 h-100"><h2 class="h6">Recent runs (counts only)</h2>
      <table class="table table-sm mb-0"><thead><tr><th scope="col">When</th><th scope="col">Kind</th><th scope="col">Counts</th><th scope="col">Error</th><th scope="col">By</th></tr></thead><tbody>
      <?php foreach (connect_directory_recent_runs($id) as $run): ?>
        <tr><td class="small"><?= $h($run['created_at']) ?></td><td><?= $h($run['kind']) ?></td>
          <td class="small"><?= $h(implode(', ', array_map(fn($k, $v) => "{$k} {$v}", array_keys((array)json_decode($run['counts'], true)), (array)json_decode($run['counts'], true)))) ?></td>
          <td class="small text-danger"><?= $h($run['error'] ?? '') ?></td><td class="small"><?= $h($run['actor'] ?? '') ?></td></tr>
      <?php endforeach; ?></tbody></table></div></div>
  </div>
  <div class="card p-3 mt-3"><h2 class="h6">Linked customers (<?= count($links) ?>)</h2>
    <p class="small">Name authority: <strong>hub</strong> proposes the hub's renames here; <strong>OPNManager</strong> keeps the local name, and the customer may then be
      offered back to the hub on the Populate step (reverse synchronisation for that customer only).</p>
    <div class="table-responsive"><table class="table table-sm"><thead><tr><th scope="col">Customer</th><th scope="col">Hub customer ID</th><th scope="col">How</th><th scope="col">Name authority</th><th scope="col">Last sync</th><th scope="col">Last seen</th><th scope="col"><span class="visually-hidden">Select</span></th></tr></thead><tbody>
    <?php foreach ($links as $l): ?>
      <tr><td><?= $h($l['customer_name'] ?? '#' . $l['customer_id']) ?></td><td><code><?= $h($l['remote_id']) ?></code></td><td><?= $h($l['origin'] === 'import' ? 'Imported' : 'Linked') ?></td>
        <td><form method="post" class="d-flex gap-1"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="step" value="ongoing">
          <input type="hidden" name="link_id" value="<?= (int)$l['id'] ?>"><input type="hidden" name="action" value="authority">
          <select name="authority" class="form-select form-select-sm w-auto" data-autosubmit aria-label="Name authority" <?= can('connect.map') ? '' : 'disabled' ?>>
            <option value="hub" <?= $l['authority'] === 'hub' ? 'selected' : '' ?>>Hub</option><option value="local" <?= $l['authority'] === 'local' ? 'selected' : '' ?>>OPNManager</option></select></form></td>
        <td class="small"><?= $h($l['last_synced_at'] ?? '—') ?></td><td class="small"><?= $h($l['last_seen_at'] ?? '—') ?></td>
        <td><?php if (can('connect.map')): ?><form method="post"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="step" value="ongoing">
          <input type="hidden" name="link_id" value="<?= (int)$l['id'] ?>"><button class="btn btn-link btn-sm p-0" name="action" value="unlink" data-confirm="Remove this link? The customer is kept.">Unlink</button></form><?php endif; ?></td></tr>
    <?php endforeach; ?></tbody></table></div></div>
<?php endif; ?>
<?php if ($step === 'ongoing'):
    $hist = db()->prepare("SELECT h.created_at, h.action, h.detail, h.actor FROM connect_mapping_history h
                           WHERE h.connection_id = ? AND h.action LIKE 'directory\\_%' ORDER BY h.id DESC LIMIT 50");
    $hist->execute([$id]); ?>
  <div class="card p-3 mt-3"><h2 class="h6">Import history</h2>
    <table class="table table-sm mb-0"><thead><tr><th scope="col">When</th><th scope="col">Decision</th><th scope="col">Detail</th><th scope="col">By</th></tr></thead><tbody>
    <?php foreach ($hist->fetchAll(PDO::FETCH_ASSOC) as $hr): ?>
      <tr><td class="small"><?= $h($hr['created_at']) ?></td><td><?= $h(str_replace(['directory_', '_'], ['', ' '], $hr['action'])) ?></td>
        <td class="small"><?= $h($hr['detail']) ?></td><td class="small"><?= $h($hr['actor'] ?? '') ?></td></tr>
    <?php endforeach; ?></tbody></table></div>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
