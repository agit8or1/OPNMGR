<?php
/**
 * Fleet > Groups (roadmap fleet.groups): named groups of firewalls, many-to-many, used to filter the firewall list and
 * the dashboard and to target bulk operations. Library and the customer-scope rules: inc/firewall_groups.php.
 *
 * Viewing needs firewall.view; every change needs group.manage and a valid CSRF token. A group the user may not see
 * answers exactly like a group that does not exist (404, "Group not found.").
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/customers.php';
require_once __DIR__ . '/inc/firewall_groups.php';
require_permission('firewall.view');

$canManage = can('group.manage');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$viewId = (int)($_GET['id'] ?? 0);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    $groupId = (int)($_POST['group_id'] ?? 0);
    // Every change needs group.manage (403 and audited otherwise), then a valid CSRF token.
    require_permission('group.manage');
    if (!csrf_verify((string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } else {
        $r = match ($action) {
            'save'    => fg_save($_POST, $groupId > 0 ? $groupId : null),
            'delete'  => fg_delete($groupId),
            'members' => fg_set_members($groupId, (array)($_POST['firewalls'] ?? [])),
            default   => ['ok' => false, 'error' => 'Unknown action.'],
        };
        if ($r['ok']) {
            $noticeType = 'success';
            $notice = match ($action) {
                'save'    => $groupId > 0 ? 'Group saved.' : 'Group added.',
                'delete'  => 'Group deleted. Its firewalls are unchanged.',
                default   => sprintf('Members saved: %d added, %d removed.', $r['added'] ?? 0, $r['removed'] ?? 0),
            };
            if ($action === 'save' && $groupId === 0) {
                $viewId = (int)$r['id'];
            }
            if ($action === 'delete') {
                $viewId = 0;
            }
        } else {
            if ($r['error'] === 'Group not found.') {
                http_response_code(404);
                $viewId = 0;
            } else {
                http_response_code(422);
            }
            [$notice, $noticeType] = [$r['error'], 'danger'];
        }
    }
}

$group = $viewId > 0 ? fg_get($viewId) : null;
if ($viewId > 0 && $group === null) {
    // Missing and out of scope look the same: no id, no name, no hint.
    http_response_code(404);
    [$notice, $noticeType] = ['Group not found.', 'danger'];
}
$groups = $group === null ? fg_list() : [];
$customers = customer_list();
$unrestricted = scope_customer_ids() === null;
$members = $group !== null ? fg_members((int)$group['id']) : [];
$eligible = $group !== null ? fg_eligible_firewalls($group) : [];
$memberIds = array_flip(array_map(fn($m) => (int)$m['id'], $members));
$eligibleIds = array_flip(array_map(fn($f) => (int)$f['id'], $eligible));
$stale = array_values(array_filter($members, fn($m) => !isset($eligibleIds[(int)$m['id']])));

$page_title = $group !== null ? 'Group: ' . $group['name'] : 'Firewall groups';
$csrf = csrf_token();
include __DIR__ . '/inc/header.php';
?>
<?php $gid = $group !== null ? (int)$group['id'] : 0; ?>
<div class="page-header">
  <h1><?php if ($group === null): ?>Firewall groups<?php else: ?><?= $h($group['name']) ?> <span class="text-muted fw-normal">· <?= $group['customer_id'] === null ? 'All customers' : $h($group['customer_name']) ?></span><?php endif; ?></h1>
  <div class="page-actions">
    <?php if ($group === null && $canManage): ?>
    <button type="button" class="btn btn-primary" data-bs-toggle="modal" data-bs-target="#groupModal" data-group-form="new"><i class="fas fa-plus" aria-hidden="true"></i>Add group</button>
    <?php elseif ($group !== null): ?>
    <a class="btn btn-secondary" href="/firewall_groups.php"><i class="fas fa-arrow-left" aria-hidden="true"></i>All groups</a>
    <a class="btn btn-secondary" href="/firewalls.php?group=<?= $gid ?>"><i class="fas fa-shield-halved" aria-hidden="true"></i>Show in firewall list</a>
    <?php if (can('bulk.operate')): ?>
    <a class="btn btn-primary" href="/bulk_operations.php?group=<?= $gid ?>"><i class="fas fa-layer-group" aria-hidden="true"></i>Bulk operation</a>
    <?php endif; ?>
    <?php endif; ?>
  </div>
  <p class="page-description"><?php if ($group === null): ?>Named sets of firewalls, independent of customer and site: a firewall can be in any number of groups. Filter the firewall list and the dashboard by group, or run a bulk operation on one. A customer's group holds only that customer's firewalls.<?php else: ?><?= $group['description'] !== '' ? $h($group['description']) : 'Members of this group.' ?> <?= count($members) ?> firewall(s).<?php endif; ?></p>
</div>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>

<?php if ($group === null): ?>
<div class="card">
  <?php if (!$groups): ?>
    <div class="empty-state"><div class="empty-icon"><i class="fas fa-object-group" aria-hidden="true"></i></div>
      <div class="empty-title">No groups yet</div>
      <div><?= $canManage ? 'Use Add group to create one, then choose its firewalls.' : 'Groups are created by administrators and technicians.' ?></div></div>
  <?php else: ?>
  <div class="table-responsive" role="region" aria-label="Firewall groups" tabindex="0">
    <table class="table mb-0">
      <thead><tr><th scope="col">Group</th><th scope="col">Customer</th><th scope="col" class="num text-end">Firewalls</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>
      <?php foreach ($groups as $g): $gid = (int)$g['id']; ?>
        <tr>
          <td><a class="fw-medium" href="/firewall_groups.php?id=<?= $gid ?>"><?= $h($g['name']) ?></a>
            <?= $g['description'] !== '' ? '<div class="text-muted small">' . $h($g['description']) . '</div>' : '' ?></td>
          <td><?= $g['customer_id'] === null ? '<span class="text-muted">All customers</span>' : $h($g['customer_name']) ?></td>
          <td class="num text-end"><a href="/firewalls.php?group=<?= $gid ?>"><?= (int)$g['member_count'] ?></a></td>
          <td class="text-end text-nowrap">
            <?php if (can('bulk.operate')): ?>
            <a class="icon-button" href="/bulk_operations.php?group=<?= $gid ?>" aria-label="Bulk operation on <?= $h($g['name']) ?>" title="Bulk operation"><i class="fas fa-layer-group" aria-hidden="true"></i></a>
            <?php endif; ?>
            <?php if ($canManage): ?>
            <button type="button" class="icon-button" aria-label="Edit group <?= $h($g['name']) ?>" title="Edit" data-bs-toggle="modal" data-bs-target="#groupModal"
                    data-group="<?= $h(json_encode(['id' => $gid, 'name' => $g['name'], 'description' => $g['description'], 'customer_id' => $g['customer_id'] === null ? 0 : (int)$g['customer_id']])) ?>"
                    data-group-form="edit"><i class="fas fa-pen" aria-hidden="true"></i></button>
            <form method="post" class="d-inline" data-confirm="Delete the group <?= $h($g['name']) ?>? Its firewalls are not changed." data-confirm-danger>
              <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="group_id" value="<?= $gid ?>">
              <button class="icon-button" aria-label="Delete group <?= $h($g['name']) ?>" title="Delete"><i class="fas fa-trash" aria-hidden="true"></i></button>
            </form>
            <?php endif; ?>
          </td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</div>

<?php if ($canManage): ?>
<div class="modal fade" id="groupModal" tabindex="-1" aria-labelledby="groupModalTitle" aria-hidden="true">
  <div class="modal-dialog"><div class="modal-content">
    <form method="post">
      <div class="modal-header"><h2 class="modal-title" id="groupModalTitle">Add group</h2><button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button></div>
      <div class="modal-body vstack gap-3">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="save"><input type="hidden" name="group_id" id="g-id" value="0">
        <div><label class="form-label" for="g-name">Name</label><input class="form-control" id="g-name" name="name" required maxlength="<?= FG_NAME_MAX ?>" placeholder="e.g. Branch offices, Pilot ring"></div>
        <div><label class="form-label" for="g-desc">Description</label><input class="form-control" id="g-desc" name="description" maxlength="<?= FG_DESCRIPTION_MAX ?>"></div>
        <div><label class="form-label" for="g-customer">Customer</label>
          <select class="form-select" id="g-customer" name="customer_id">
            <?php if ($unrestricted): ?><option value="0">All customers (fleet-wide group)</option><?php endif; ?>
            <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></option><?php endforeach; ?>
          </select>
          <div class="form-text">A customer's group holds only that customer's firewalls. Fleet-wide groups are visible only to users who can see every customer.</div></div>
      </div>
      <div class="modal-footer"><button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button><button class="btn btn-primary" id="g-submit">Add group</button></div>
    </form>
  </div></div>
</div>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
document.addEventListener('click', function (e) {
  var b = e.target.closest('[data-group-form]');
  if (b) { groupForm(b.getAttribute('data-group-form') === 'edit' ? b : null); }
});
function groupForm(btn) {
  var d = btn ? JSON.parse(btn.getAttribute('data-group')) : null;
  document.getElementById('groupModalTitle').textContent = d ? 'Edit group' : 'Add group';
  document.getElementById('g-submit').textContent = d ? 'Save group' : 'Add group';
  document.getElementById('g-id').value = d ? d.id : 0;
  document.getElementById('g-name').value = d ? (d.name || '') : '';
  document.getElementById('g-desc').value = d ? (d.description || '') : '';
  var sel = document.getElementById('g-customer');
  if (d) { sel.value = String(d.customer_id); } else { sel.selectedIndex = 0; }
}
</script>
<?php endif; ?>

<?php else: ?>
<?php if ($stale): ?>
<div class="alert alert-warning">
  <?= count($stale) ?> member(s) no longer belong to this group's customer: <?= $h(implode(', ', array_map(fn($m) => (string)$m['hostname'], $stale))) ?>.
  Save the members to remove them; until then users limited to this customer cannot see the group.
</div>
<?php endif; ?>

<form method="post" class="card" id="membersForm">
  <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="members"><input type="hidden" name="group_id" value="<?= $gid ?>">
  <div class="card-header py-2 d-flex justify-content-between align-items-center">
    <strong class="small"><?= $canManage ? 'Choose the firewalls in this group' : 'Firewalls in this group' ?></strong>
    <?php if ($canManage): ?><button class="btn btn-sm btn-primary">Save members</button><?php endif; ?>
  </div>
  <?php $rowsShown = $canManage ? $eligible : $members; ?>
  <?php if (!$rowsShown): ?>
    <div class="empty-state"><div class="empty-title">No firewalls</div>
      <div><?= $canManage ? 'There are no firewalls you can add to this group.' : 'This group has no members.' ?></div></div>
  <?php else: ?>
  <div class="table-responsive scroll-y-400" role="region" aria-label="Group members" tabindex="0">
    <table class="table table-sm table-hover align-middle mb-0">
      <thead><tr><?php if ($canManage): ?><th scope="col" class="col-w-xs"><span class="visually-hidden">Member</span></th><?php endif; ?>
        <th scope="col">Firewall</th><th scope="col">Customer / Site</th><th scope="col">Status</th></tr></thead>
      <tbody>
      <?php foreach ($rowsShown as $f): $fid = (int)$f['id']; ?>
        <tr>
          <?php if ($canManage): ?>
          <td><input type="checkbox" class="form-check-input" name="firewalls[]" value="<?= $fid ?>" <?= isset($memberIds[$fid]) ? 'checked' : '' ?> aria-label="Member: <?= $h($f['hostname']) ?>"></td>
          <?php endif; ?>
          <td class="small"><a href="/firewall_details.php?id=<?= $fid ?>"><?= $h($f['hostname']) ?></a></td>
          <td class="small text-muted"><?= $h($f['customer_name'] ?: 'Unassigned') ?><?= $f['site_name'] ? ' / ' . $h($f['site_name']) : '' ?></td>
          <td><span class="status-badge tone-<?= $f['status'] === 'online' ? 'success' : 'secondary' ?>"><?= $h($f['status'] ?: 'unknown') ?></span></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</form>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
