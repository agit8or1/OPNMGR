<?php
/**
 * Administering customer logins (msp.tenant_logins) from users.php: the two switches and creating a customer account.
 * users.php has passed requireAdmin() and verified CSRF before calling customer_portal_admin_post(). Disabling,
 * enabling and deleting a customer account use the page's existing per-user actions.
 */
require_once __DIR__ . '/../secrets.php';

if (!function_exists('customer_portal_admin_post')) {
    /**
     * Handle a customer-login form of users.php. Returns null when the POST is not one of them.
     *
     * @param array<string,mixed> $post
     * @return array{ok:bool, message:string}|null
     */
    function customer_portal_admin_post(array $post): ?array
    {
        if (isset($post['customer_login_settings'])) {
            if (!can('settings.manage')) {
                return ['ok' => false, 'message' => 'Your role does not permit this operation.'];
            }
            save_setting('customer_logins_enabled', !empty($post['customer_logins_enabled']) ? '1' : '0');
            save_setting('customer_logins_require_mfa', !empty($post['customer_logins_require_mfa']) ? '1' : '0');
            return ['ok' => true, 'message' => customer_logins_enabled()
                ? 'Customer logins are on.' : 'Customer logins are off. Customer accounts cannot sign in, and open customer sessions end on their next request.'];
        }
        if (isset($post['add_customer_user'])) {
            if (!can('user.manage')) {
                return ['ok' => false, 'message' => 'Your role does not permit this operation.'];
            }
            return customer_portal_admin_create($post);
        }
        return null;
    }
}

if (!function_exists('customer_portal_admin_create')) {
    /** @return array{ok:bool, message:string} */
    function customer_portal_admin_create(array $post): array
    {
        $username = trim((string)($post['username'] ?? ''));
        $password = (string)($post['password'] ?? '');
        $customerId = (int)($post['customer_id'] ?? 0);
        if (!preg_match('/^[A-Za-z0-9._@-]{3,64}$/', $username)) {
            return ['ok' => false, 'message' => 'Choose a user name of 3 to 64 letters, digits, dots, dashes, underscores or @.'];
        }
        if (strlen($password) < PORTAL_PASSWORD_MIN) {
            return ['ok' => false, 'message' => 'A customer account needs a password of at least ' . PORTAL_PASSWORD_MIN . ' characters.'];
        }
        $c = db()->prepare('SELECT id, name FROM customers WHERE id = ? AND is_active = 1');
        $c->execute([$customerId]);
        $customer = $c->fetch(PDO::FETCH_ASSOC);
        if (!$customer) {
            return ['ok' => false, 'message' => 'Pick the customer this account belongs to.'];
        }
        try {
            db()->prepare("INSERT INTO users (username, password, first_name, last_name, email, role, customer_id, is_active)
                           VALUES (?, ?, ?, ?, ?, 'customer', ?, 1)")
                ->execute([$username, password_hash($password, PASSWORD_DEFAULT), trim((string)($post['first_name'] ?? '')),
                           trim((string)($post['last_name'] ?? '')), trim((string)($post['email'] ?? '')), (int)$customer['id']]);
        } catch (PDOException $e) {
            return ['ok' => false, 'message' => 'That user name is already taken.'];
        }
        $id = (int)db()->lastInsertId();
        audit_log('user.create', [
            'object_type' => 'user',
            'object_id'   => (string)$id,
            'customer_id' => (int)$customer['id'],
            'message'     => 'Created customer account ' . $username . ' for ' . $customer['name'],
        ]);
        return ['ok' => true, 'message' => 'Customer account ' . $username . ' created for ' . $customer['name']
            . (customer_logins_enabled() ? '.' : '. It cannot sign in until customer logins are turned on.')];
    }
}

if (!function_exists('customer_portal_admin_customers')) {
    /** Active customers for the picker. @return array<int, array{id:int, name:string}> */
    function customer_portal_admin_customers(): array
    {
        return db()->query('SELECT id, name FROM customers WHERE is_active = 1 ORDER BY name')->fetchAll(PDO::FETCH_ASSOC);
    }
}
