<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
// This page changes roles. It used to require only a login, so any signed-in
// account - read-only included - could POST a role change for any user,
// itself among them.
require_permission('user.manage');

$msg = '';
$id = intval($_GET['id'] ?? 0);
if ($id <= 0) { header('Location: /users.php'); exit; }

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (!csrf_verify($_POST['csrf'] ?? '')) { $msg='Bad CSRF'; }
  else {
    $first_name = trim($_POST['first_name'] ?? '');
    $last_name = trim($_POST['last_name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    // Staff roles only; a retired ('customer') account keeps its role and is never promoted (3.150.0).
    $cur = db()->prepare('SELECT role FROM users WHERE id = ?');
    $cur->execute([$id]);
    $curRole = $cur->fetchColumn();
    $role = role_for_update($curRole === false ? null : (string)$curRole, $_POST['role'] ?? null);
    $alert_levels = $_POST['alert_levels'] ?? [];
    $alert_levels_value = !empty($alert_levels) ? implode(',', $alert_levels) : 'warning,critical';
    $stmt = db()->prepare('UPDATE users SET first_name = :fn, last_name = :ln, email = :em, role = :r, alert_levels = :al WHERE id = :id');
    $stmt->execute([':fn'=>$first_name,':ln'=>$last_name,':em'=>$email,':r'=>$role,':al'=>$alert_levels_value,':id'=>$id]);
    // Customer access: "all" clears the scope; "selected" stores the ticked
    // customers. Selecting none would lock the user out of every customer, so
    // it is refused rather than guessed at.
    if (($_POST['scope_mode'] ?? 'all') === 'selected') {
      $picked = array_map('intval', (array)($_POST['scope_customers'] ?? []));
      if (!$picked) {
        $msg = 'User updated, but customer access was not changed: tick at least one customer or choose All customers.';
      } else {
        scope_set_customers($id, $picked);
        $msg = 'User updated.';
      }
    } else {
      scope_set_customers($id, []);
      $msg = 'User updated.';
    }
  }
}

$stmt = db()->prepare('SELECT id, username, first_name, last_name, email, role, alert_levels FROM users WHERE id = :id LIMIT 1');
$stmt->execute([':id'=>$id]);
$user = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$user) { header('Location: /users.php'); exit; }
$allCustomers = db()->query('SELECT id, name FROM customers ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
$scoped = db()->prepare('SELECT customer_id FROM user_customer_scopes WHERE user_id = ?');
$scoped->execute([$id]);
$scopedIds = array_map('intval', $scoped->fetchAll(PDO::FETCH_COLUMN));
include __DIR__ . '/inc/header.php';
?>
<div class="container content-narrow">
  <div class="page-header"><h1>Edit user: <?php echo htmlspecialchars($user['username']); ?></h1></div>
  <?php if ($msg): ?><div class="alert alert-<?php echo str_contains($msg, 'not changed') ? 'warning' : 'success'; ?>"><?php echo htmlspecialchars($msg); ?></div><?php endif; ?>
  <form method="post">
    <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
    <div class="mb-3"><label class="form-label">First name</label><input aria-label="First name" name="first_name" class="form-control" value="<?php echo htmlspecialchars($user['first_name']); ?>"></div>
    <div class="mb-3"><label class="form-label">Last name</label><input aria-label="Last name" name="last_name" class="form-control" value="<?php echo htmlspecialchars($user['last_name']); ?>"></div>
    <div class="mb-3"><label class="form-label">Email</label><input aria-label="Email" name="email" class="form-control" value="<?php echo htmlspecialchars($user['email']); ?>"></div>
    
    <!-- Alert Preferences Card -->
    <div class="mb-3">
      <div class="card border-primary">
        <div class="card-header bg-primary">
          <i class="fas fa-bell me-2"></i><strong>Alert Preferences</strong>
        </div>
        <div class="card-body">
          <p class="text-muted mb-3">
            <i class="fas fa-info-circle me-1"></i>
            Select which alert levels this user should receive via email. Uncheck any levels you don't want to receive.
          </p>
          <?php
          $user_levels = !empty($user['alert_levels']) ? explode(',', $user['alert_levels']) : ['warning', 'critical'];
          ?>
          <div class="form-check mb-2">
            <input class="form-check-input" type="checkbox" name="alert_levels[]" value="critical" id="alert_critical" <?php echo in_array('critical', $user_levels) ? 'checked' : ''; ?>>
            <label class="form-check-label" for="alert_critical">
              <span class="status-badge tone-danger me-2"><i class="fas fa-exclamation-circle me-1"></i>CRITICAL</span> 
              <strong>Urgent issues requiring immediate attention</strong>
            </label>
          </div>
          <div class="form-check mb-2">
            <input class="form-check-input" type="checkbox" name="alert_levels[]" value="warning" id="alert_warning" <?php echo in_array('warning', $user_levels) ? 'checked' : ''; ?>>
            <label class="form-check-label" for="alert_warning">
              <span class="status-badge tone-warning me-2"><i class="fas fa-exclamation-triangle me-1"></i>WARNING</span> 
              <strong>Important issues that need attention</strong>
            </label>
          </div>
          <div class="form-check mb-0">
            <input class="form-check-input" type="checkbox" name="alert_levels[]" value="info" id="alert_info" <?php echo in_array('info', $user_levels) ? 'checked' : ''; ?>>
            <label class="form-check-label" for="alert_info">
              <span class="status-badge tone-info me-2"><i class="fas fa-info-circle me-1"></i>INFO</span> 
              <strong>Informational alerts and status updates</strong>
            </label>
          </div>
        </div>
      </div>
    </div>
    
    <div class="mb-3"><label class="form-label">Role</label>
      <select aria-label="Role" name="role" class="form-select"><?php echo render_role_options($user['role']); ?></select>
    </div>
    <div class="mb-3">
      <div class="card">
        <div class="card-header"><i class="fas fa-building me-2"></i><strong>Customer access</strong></div>
        <div class="card-body">
          <p class="text-muted mb-2">Limit which customers' firewalls, incidents, reports and campaigns this user can see and act on.
            Administrators always see every customer, whatever is set here. Firewalls with no customer are visible only to unrestricted users.</p>
          <div class="form-check">
            <input class="form-check-input" type="radio" name="scope_mode" value="all" id="scope_all" <?php echo $scopedIds ? '' : 'checked'; ?>>
            <label class="form-check-label" for="scope_all">All customers</label>
          </div>
          <div class="form-check mb-2">
            <input class="form-check-input" type="radio" name="scope_mode" value="selected" id="scope_sel" <?php echo $scopedIds ? 'checked' : ''; ?>>
            <label class="form-check-label" for="scope_sel">Only these customers:</label>
          </div>
          <?php if (!$allCustomers): ?>
            <div class="text-muted small">No customers exist yet.</div>
          <?php endif; ?>
          <?php foreach ($allCustomers as $c): ?>
          <div class="form-check ms-4">
            <input class="form-check-input" type="checkbox" name="scope_customers[]" value="<?php echo (int)$c['id']; ?>" id="scope_c<?php echo (int)$c['id']; ?>" <?php echo in_array((int)$c['id'], $scopedIds, true) ? 'checked' : ''; ?>>
            <label class="form-check-label" for="scope_c<?php echo (int)$c['id']; ?>"><?php echo htmlspecialchars($c['name']); ?></label>
          </div>
          <?php endforeach; ?>
        </div>
      </div>
    </div>
    <button class="btn btn-primary">Save</button>
    <a href="/users.php" class="btn btn-link ms-2">Cancel</a>
  </form>
</div>
<?php include __DIR__ . '/inc/footer.php';
