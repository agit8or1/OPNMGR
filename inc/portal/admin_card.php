<?php
/**
 * users.php: the customer logins card (msp.tenant_logins). Included after requireAdmin(); expects csrf_token().
 */
$cpOn = customer_logins_enabled();
$cpMfa = customer_logins_require_mfa();
$cpCustomers = customer_portal_admin_customers();
$cpE = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
?>
<div class="card mt-3" id="customer-logins">
  <div class="card-header d-flex align-items-center gap-2">
    <h2 class="h6 mb-0">Customer logins</h2>
    <span class="status-badge tone-<?= $cpOn ? 'success' : 'neutral' ?>"><?= $cpOn ? 'On' : 'Off' ?></span>
  </div>
  <div class="card-body">
    <p class="text-muted small">A customer account sees one customer's firewall status, open alerts and the reports you publish to its portal
      (Reports &gt; a report &gt; Customer portal). It opens no staff page, API or tool, and cannot have API tokens. See docs/CUSTOMER_PORTAL.md.</p>
    <form method="post" class="row g-3 align-items-center mb-4">
      <input type="hidden" name="csrf" value="<?= $cpE(csrf_token()) ?>">
      <div class="col-auto form-check form-switch ms-2">
        <input class="form-check-input" type="checkbox" role="switch" id="customer_logins_enabled" name="customer_logins_enabled" value="1"<?= $cpOn ? ' checked' : '' ?>>
        <label class="form-check-label" for="customer_logins_enabled">Allow customer accounts to sign in</label>
      </div>
      <div class="col-auto form-check form-switch ms-2">
        <input class="form-check-input" type="checkbox" role="switch" id="customer_logins_require_mfa" name="customer_logins_require_mfa" value="1"<?= $cpMfa ? ' checked' : '' ?>>
        <label class="form-check-label" for="customer_logins_require_mfa">Require two-factor sign-in for customer accounts</label>
      </div>
      <div class="col-auto"><button type="submit" name="customer_login_settings" class="btn btn-sm btn-outline-primary">Save</button></div>
    </form>

    <h3 class="h6">Add customer account</h3>
    <?php if (!$cpCustomers): ?>
      <p class="text-muted mb-0">Create a customer first (Customers).</p>
    <?php else: ?>
    <form method="post" class="row g-3" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= $cpE(csrf_token()) ?>">
      <div class="col-md-3">
        <label class="form-label" for="cp_customer">Customer</label>
        <select class="form-select" id="cp_customer" name="customer_id" required>
          <option value="">Choose...</option>
          <?php foreach ($cpCustomers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $cpE($c['name']) ?></option><?php endforeach; ?>
        </select>
      </div>
      <div class="col-md-2"><label class="form-label" for="cp_username">User name</label><input type="text" class="form-control" id="cp_username" name="username" required></div>
      <div class="col-md-2"><label class="form-label" for="cp_password">Password (<?= PORTAL_PASSWORD_MIN ?>+)</label><input type="password" class="form-control" id="cp_password" name="password" minlength="<?= PORTAL_PASSWORD_MIN ?>" required autocomplete="new-password"></div>
      <div class="col-md-2"><label class="form-label" for="cp_email">Email</label><input type="email" class="form-control" id="cp_email" name="email"></div>
      <div class="col-md-1"><label class="form-label" for="cp_first">First name</label><input type="text" class="form-control" id="cp_first" name="first_name"></div>
      <div class="col-md-1"><label class="form-label" for="cp_last">Last name</label><input type="text" class="form-control" id="cp_last" name="last_name"></div>
      <div class="col-md-auto d-flex align-items-end"><button type="submit" name="add_customer_user" class="btn btn-success"><i class="fa fa-plus me-2" aria-hidden="true"></i>Add</button></div>
    </form>
    <?php endif; ?>
  </div>
</div>
