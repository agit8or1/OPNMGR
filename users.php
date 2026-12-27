<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/public_api.php';
require_once __DIR__ . '/inc/portal/admin.php';

// Authorise before anything is emitted. requireAdmin() sends a redirect and
// exits, but inc/header.php starts sending the page, and header('Location: ...')
// cannot take effect once output has begun - so including it first turned the
// redirect into a 200 with a truncated page for any non-admin who asked.
requireAdmin();

// Handle user actions
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $message = '<div class="alert alert-danger">CSRF validation failed. Please try again.</div>';
    } elseif (($cp = customer_portal_admin_post($_POST)) !== null) {
        // Customer logins (msp.tenant_logins): the switches and adding a customer account.
        $message = '<div class="alert alert-' . ($cp['ok'] ? 'success' : 'danger') . '">' . htmlspecialchars($cp['message']) . '</div>';
    } elseif (isset($_POST['add_user'])) {
        $username = trim($_POST['username']);
        $password = $_POST['password'];
        $firstName = trim($_POST['first_name']);
        $lastName = trim($_POST['last_name']);
        $email = trim($_POST['email']);
        $role = sanitize_role($_POST['role'] ?? null);
        
        if (empty($username) || empty($password)) {
            $message = '<div class="alert alert-danger">Username and password are required.</div>';
        } else {
            try {
                $hashedPassword = password_hash($password, PASSWORD_DEFAULT);
                $stmt = db()->prepare("INSERT INTO users (username, password, first_name, last_name, email, role) VALUES (?, ?, ?, ?, ?, ?)");
                $stmt->execute([$username, $hashedPassword, $firstName, $lastName, $email, $role]);
                $message = '<div class="alert alert-success">User added successfully!</div>';
            } catch (PDOException $e) {
                error_log("users.php error: " . $e->getMessage());
                $message = '<div class="alert alert-danger">An internal error occurred while adding the user.</div>';
            }
        }
    } elseif (isset($_POST['delete_user'])) {
        $userId = $_POST['user_id'];
        if ($userId != $_SESSION['user_id']) { // Prevent self-deletion
            $stmt = db()->prepare("DELETE FROM users WHERE id = ?");
            $stmt->execute([$userId]);
            $message = '<div class="alert alert-success">User deleted successfully!</div>';
        } else {
            $message = '<div class="alert alert-danger">You cannot delete your own account.</div>';
        }
    } elseif (isset($_POST['set_active'])) {
        // Deleting an account destroys who did what; deactivating keeps the
        // audit trail intact and stops the login. users.is_active has been in
        // the schema all along with nothing reading it - inc/auth.php enforces
        // it now, at login and on a short interval for sessions already open.
        $userId = (int) ($_POST['user_id'] ?? 0);
        $makeActive = (int) ($_POST['set_active'] === 'activate');

        if ($userId === (int) $_SESSION['user_id'] && !$makeActive) {
            $message = '<div class="alert alert-danger">You cannot deactivate your own account.</div>';
        } else {
            // Never leave the installation with no way in.
            $remaining = 0;
            if (!$makeActive) {
                $stmt = db()->prepare(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND id <> ?"
                );
                $stmt->execute([$userId]);
                $remaining = (int) $stmt->fetchColumn();
            }

            $target = db()->prepare('SELECT username, role FROM users WHERE id = ?');
            $target->execute([$userId]);
            $targetUser = $target->fetch(PDO::FETCH_ASSOC);

            if (!$targetUser) {
                $message = '<div class="alert alert-danger">No such user.</div>';
            } elseif (!$makeActive && $targetUser['role'] === 'admin' && $remaining === 0) {
                $message = '<div class="alert alert-danger">This is the last active administrator. '
                         . 'Deactivating it would leave nobody able to administer this installation.</div>';
            } else {
                db()->prepare('UPDATE users SET is_active = ? WHERE id = ?')
                    ->execute([$makeActive, $userId]);
                if (!$makeActive) {
                    auth_revoke_sessions((int) $userId, 'account deactivated');
                    // API tokens are revoked for good: reactivating the account does not bring them back.
                    papi_tokens_revoke_for_user((int) $userId, 'account deactivated');
                }

                if (function_exists('audit_log')) {
                    audit_log($makeActive ? 'user.activate' : 'user.deactivate', [
                        'success'     => true,
                        'object_type' => 'user',
                        'object_id'   => (string) $userId,
                        'message'     => ($makeActive ? 'Activated ' : 'Deactivated ')
                                       . $targetUser['username'],
                    ]);
                }

                $message = '<div class="alert alert-success">'
                         . htmlspecialchars($targetUser['username'])
                         . ($makeActive ? ' activated.' : ' deactivated. Its open sessions have ended and its API tokens are revoked.')
                         . '</div>';
            }
        }
    } elseif (isset($_POST['change_password'])) {
        $newPassword = $_POST['new_password'];
        $confirmPassword = $_POST['confirm_password'];
        
        if (empty($newPassword) || strlen($newPassword) < 6) {
            $message = '<div class="alert alert-danger">Password must be at least 6 characters long.</div>';
        } elseif ($newPassword !== $confirmPassword) {
            $message = '<div class="alert alert-danger">Passwords do not match.</div>';
        } else {
            try {
                $hashedPassword = password_hash($newPassword, PASSWORD_DEFAULT);
                $stmt = db()->prepare("UPDATE users SET password = ? WHERE id = ?");
                $stmt->execute([$hashedPassword, $_SESSION['user_id']]);
                // Every other session of this account ends; this one continues.
                auth_revoke_sessions((int) $_SESSION['user_id'], 'password changed', true);
                papi_tokens_revoke_for_user((int) $_SESSION['user_id'], 'password changed');
                $message = '<div class="alert alert-success">Password changed successfully!</div>';
            } catch (PDOException $e) {
                error_log("users.php error: " . $e->getMessage());
                $message = '<div class="alert alert-danger">An internal error occurred while changing the password.</div>';
            }
        }
    } elseif (isset($_POST['edit_user'])) {
        $userId = $_POST['user_id'];
        $firstName = trim($_POST['first_name']);
        $lastName = trim($_POST['last_name']);
        $username = trim($_POST['username']);
        $email = trim($_POST['email']);
        $role = sanitize_role($_POST['role'] ?? null);
        // A customer account stays a customer account (msp.tenant_logins): the staff role selector cannot promote it,
        // and no staff account can be turned into one here.
        $current = db()->prepare('SELECT role FROM users WHERE id = ?');
        $current->execute([(int) $userId]);
        if ($current->fetchColumn() === 'customer') {
            $role = 'customer';
        }
        $password = $_POST['password'];
        
        if (empty($username)) {
            $message = '<div class="alert alert-danger">Username is required.</div>';
        } else {
            try {
                if (!empty($password)) {
                    $hashedPassword = password_hash($password, PASSWORD_DEFAULT);
                    $stmt = db()->prepare("UPDATE users SET first_name = ?, last_name = ?, username = ?, email = ?, role = ?, password = ? WHERE id = ?");
                    $stmt->execute([$firstName, $lastName, $username, $email, $role, $hashedPassword, $userId]);
                    // A reset password must not leave the old sessions alive.
                    auth_revoke_sessions((int) $userId, 'password reset by an administrator', true);
                    papi_tokens_revoke_for_user((int) $userId, 'password reset by an administrator');
                } else {
                    $stmt = db()->prepare("UPDATE users SET first_name = ?, last_name = ?, username = ?, email = ?, role = ? WHERE id = ?");
                    $stmt->execute([$firstName, $lastName, $username, $email, $role, $userId]);
                }
                // A role change needs no revocation: every request re-reads the
                // role (auth_sync_session), so it applies on the next request.
                if (function_exists('audit_log')) {
                    audit_log('user.update', [
                        'object_type' => 'user', 'object_id' => (string) $userId,
                        'message' => 'Updated ' . $username . ' (role ' . $role . ')'
                                   . (!empty($password) ? ', password reset' : ''),
                    ]);
                }
                $message = '<div class="alert alert-success">User updated successfully!</div>';
            } catch (PDOException $e) {
                error_log("users.php error: " . $e->getMessage());
                $message = '<div class="alert alert-danger">An internal error occurred while updating the user.</div>';
            }
        }
    }
}

// Get all users
$stmt = db()->query("SELECT u.id, u.username, u.first_name, u.last_name, u.email, u.role, u.created_at, u.is_active, u.last_login, c.name AS customer_name
                      FROM users u LEFT JOIN customers c ON c.id = u.customer_id ORDER BY u.role = 'customer', u.username");
$users = $stmt->fetchAll();

// Everything that might redirect has run; start the page.
require_once __DIR__ . '/inc/header.php';
?>

<div class="container-fluid">
    <div class="page-header"><h1>User Management</h1>
        <p class="page-description">Accounts, roles and passwords.</p>
    </div>
    <div class="row">
        <div class="col-12">
            <div class="card">
                <div class="card-body">
                    <?php echo $message; ?>
                    
                    <!-- Password Change Section -->
                    <div class="mb-4">
                        <h2 class="h6">Change Your Password</h2>
                        <form method="post" class="row g-3">
                            <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                            <div class="col-md-4">
                                <input type="password" class="form-control" name="new_password" placeholder="New Password" required>
                            </div>
                            <div class="col-md-4">
                                <input type="password" class="form-control" name="confirm_password" placeholder="Confirm Password" required>
                            </div>
                            <div class="col-md-4">
                                <button type="submit" name="change_password" class="btn btn-primary">
                                    <i class="fa fa-key me-2"></i>Change Password
                                </button>
                            </div>
                        </form>
                    </div>
                    
                    <hr>
                    
                    <!-- Add User Section -->
                    <div class="mb-4">
                        <h2 class="h6">Add New User</h2>
                        <form method="post" class="row g-3">
                            <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                            <div class="col-md-2">
                                <input type="text" class="form-control" name="first_name" placeholder="First Name">
                            </div>
                            <div class="col-md-2">
                                <input type="text" class="form-control" name="last_name" placeholder="Last Name">
                            </div>
                            <div class="col-md-2">
                                <input type="text" class="form-control" name="username" placeholder="Username" required>
                            </div>
                            <div class="col-md-2">
                                <input type="email" class="form-control" name="email" placeholder="Email">
                            </div>
                            <div class="col-md-2">
                                <input type="password" class="form-control" name="password" placeholder="Password" required>
                            </div>
                            <div class="col-md-1">
                                <select class="form-select" name="role" required aria-label="Role">
                                    <?php echo render_role_options('technician'); ?>
                                </select>
                            </div>
                            <div class="col-md-auto">
                                <button type="submit" name="add_user" class="btn btn-success">
                                    <i class="fa fa-plus me-2"></i>Add User
                                </button>
                            </div>
                        </form>
                    </div>
                    
                    <!-- Users List -->
                    <h2 class="h6">Current Users</h2>
                    <div class="table-responsive">
                        <table class="table table-hover">
                            <thead>
                                <tr>
                                    <th scope="col">Name</th>
                                    <th scope="col">Username</th>
                                    <th scope="col">Email</th>
                                    <th scope="col">Role</th>
                                    <th scope="col">Created</th>
                                    <th scope="col">Status</th>
                                    <th scope="col">Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($users as $user): ?>
                                <tr>
                                    <td><?php echo htmlspecialchars($user['first_name'] . ' ' . $user['last_name']); ?></td>
                                    <td><?php echo htmlspecialchars($user['username']); ?></td>
                                    <td><?php echo htmlspecialchars($user['email'] ?? ''); ?></td>
                                    <td>
                                        <span class="status-badge tone-<?php echo role_badge_class($user['role']); ?>" title="<?php echo htmlspecialchars(role_description($user['role'])); ?>">
                                            <?php echo ucfirst($user['username'] === $_SESSION['username'] ? $user['role'] . ' (You)' : $user['role']); ?>
                                        </span>
                                        <?php if ($user['role'] === 'customer'): ?><div class="small text-muted mt-1"><?php echo htmlspecialchars($user['customer_name'] ?? 'No customer: cannot sign in'); ?></div><?php endif; ?>
                                    </td>
                                    <td><?php echo date('M j, Y', strtotime($user['created_at'])); ?></td>
                                    <td>
                                        <?php $isActive = !array_key_exists('is_active', $user) || (int) $user['is_active'] === 1; ?>
                                        <span class="status-badge tone-<?php echo $isActive ? 'success' : 'secondary'; ?>">
                                            <?php echo $isActive ? 'Active' : 'Disabled'; ?>
                                        </span>
                                        <div class="small text-muted mt-1">
                                            <?php echo empty($user['last_login'])
                                                ? 'Never signed in'
                                                : 'Last ' . htmlspecialchars(date('M j, Y', strtotime($user['last_login']))); ?>
                                        </div>
                                    </td>
                                    <td>
                                        <button type="button" class="btn btn-sm btn-outline-secondary me-1" data-edit-user="<?php echo (int)$user['id']; ?>">
                                            <i class="fa fa-edit"></i> Edit
                                        </button>
                                        <?php if ($user['id'] != $_SESSION['user_id']): ?>
                                        <form method="post" class="d-inline">
                                            <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                                            <input type="hidden" name="user_id" value="<?php echo $user['id']; ?>">
                                            <button type="submit" name="set_active"
                                                    value="<?php echo $isActive ? 'deactivate' : 'activate'; ?>"
                                                    class="btn btn-sm btn-outline-<?php echo $isActive ? 'warning' : 'success'; ?> me-1">
                                                <i class="fa fa-<?php echo $isActive ? 'ban' : 'check'; ?>"></i>
                                                <?php echo $isActive ? 'Disable' : 'Enable'; ?>
                                            </button>
                                        </form>
                                        <form method="post" class="d-inline" data-confirm="Delete this user permanently? Disabling keeps their history and stops the login.">
                                            <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                                            <input type="hidden" name="user_id" value="<?php echo $user['id']; ?>">
                                            <button type="submit" name="delete_user" class="btn btn-sm btn-outline-danger">
                                                <i class="fa fa-trash"></i> Delete
                                            </button>
                                        </form>
                                        <?php else: ?>
                                        <span class="text-muted">Current User</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="container-fluid"><?php require __DIR__ . '/inc/portal/admin_card.php'; ?></div>

<!-- Edit User Modal -->
<div class="modal fade" id="editUserModal" tabindex="-1" aria-labelledby="editUserModal-title">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h2 id="editUserModal-title" class="h5 modal-title">Edit User</h2>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <form id="editUserForm" method="post">
                    <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                    <input type="hidden" name="user_id" id="editUserId">
                    <div class="mb-3">
                        <label for="editFirstName" class="form-label fw-bold">First Name</label>
                        <input type="text" class="form-control" id="editFirstName" name="first_name">
                    </div>
                    <div class="mb-3">
                        <label for="editLastName" class="form-label fw-bold">Last Name</label>
                        <input type="text" class="form-control" id="editLastName" name="last_name">
                    </div>
                    <div class="mb-3">
                        <label for="editUsername" class="form-label fw-bold">Username</label>
                        <input type="text" class="form-control" id="editUsername" name="username" required>
                    </div>
                    <div class="mb-3">
                        <label for="editEmail" class="form-label fw-bold">Email</label>
                        <input type="email" class="form-control" id="editEmail" name="email">
                    </div>
                    <div class="mb-3">
                        <label for="editRole" class="form-label fw-bold">Role</label>
                        <select class="form-select" id="editRole" name="role" required>
                            <?php echo render_role_options(); ?>
                        </select>
                        <div class="form-text">
                            <strong>Administrator</strong> &ndash; full access including users, settings, secrets, raw shell and restores.<br>
                            <strong>Technician</strong> &ndash; fleet operations, diagnostics, backups and updates. No application administration.<br>
                            <strong>Read Only</strong> &ndash; view dashboards, firewalls and reports. Cannot change anything.
                        </div>
                    </div>
                    <div class="mb-3">
                        <label for="editPassword" class="form-label fw-bold">New Password (leave blank to keep current)</label>
                        <input type="password" class="form-control" id="editPassword" name="password" placeholder="Leave blank to keep current password">
                    </div>
                    <button type="submit" name="edit_user" class="btn btn-primary">Save Changes</button>
                </form>
            </div>
        </div>
    </div>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
document.addEventListener('click', function (e) {
    var b = e.target.closest('[data-edit-user]');
    if (b) { editUser(parseInt(b.getAttribute('data-edit-user'), 10)); }
});
function editUser(userId) {
    // Fetch user data and populate modal
    fetch('get_user.php?id=' + userId)
        .then(response => response.json())
        .then(user => {
            document.getElementById('editUserId').value = user.id;
            document.getElementById('editFirstName').value = user.first_name || '';
            document.getElementById('editLastName').value = user.last_name || '';
            document.getElementById('editUsername').value = user.username;
            document.getElementById('editEmail').value = user.email || '';
            document.getElementById('editRole').value = user.role;
            
            new bootstrap.Modal(document.getElementById('editUserModal')).show();
        });
}
</script>

<?php require_once 'inc/footer.php'; ?>
