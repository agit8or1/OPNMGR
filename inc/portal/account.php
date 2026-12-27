<?php
/**
 * Customer portal account actions (msp.tenant_logins): change the password, enrol or remove the second factor. The
 * caller (portal/account.php) has passed customer_portal_require() and verified CSRF. Only the signed-in account is
 * ever changed; nothing here takes a user id from the request.
 */
require_once __DIR__ . '/../secrets.php';
require_once __DIR__ . '/../twofactor_enrol.php';
require_once __DIR__ . '/../../src/TwoFactorAuth.php';

if (!function_exists('portal_account_handle')) {
    /**
     * Run one account action for the signed-in customer account.
     *
     * @param array<string,mixed> $user the account's users row
     * @param array<string,mixed> $post
     * @return array{ok:bool, message:string, enrol_secret?:string}
     */
    function portal_account_handle(array $user, array $post): array
    {
        $uid = (int)$user['id'];
        switch ((string)($post['action'] ?? '')) {
            case 'change_password':
                return portal_account_change_password($user, $post);
            case 'totp_start':
                if (!empty($user['totp_secret'])) {
                    return ['ok' => false, 'message' => 'Two-factor sign-in is already on.'];
                }
                $_SESSION['portal_temp_2fa_secret'] = generate2FASecret();
                return ['ok' => true, 'message' => 'Scan the code with your authenticator app, then enter the code it shows.',
                        'enrol_secret' => $_SESSION['portal_temp_2fa_secret']];
            case 'totp_verify':
                $secret = (string)($_SESSION['portal_temp_2fa_secret'] ?? '');
                $code = trim((string)($post['code'] ?? ''));
                if ($secret === '' || !verify2FACode($secret, $code)) {
                    return ['ok' => false, 'message' => 'That code was not accepted. Start again and enter a current code.'];
                }
                try {
                    enable2FA($uid, $secret, TwoFactorAuth::matchStored($secret, $code));
                } catch (OpnmgrCryptoUnavailable $e) {
                    return ['ok' => false, 'message' => 'Two-factor sign-in cannot be turned on yet. Contact your service provider.'];
                }
                unset($_SESSION['portal_temp_2fa_secret']);
                audit_log('customer.totp_enabled', ['object_type' => 'user', 'object_id' => (string)$uid, 'message' => 'Customer account enrolled a second factor']);
                return ['ok' => true, 'message' => 'Two-factor sign-in is on.'];
            case 'totp_disable':
                if (customer_logins_require_mfa()) {
                    return ['ok' => false, 'message' => 'Your service provider requires two-factor sign-in; it cannot be turned off.'];
                }
                $stored = (string)opnmgr_decrypt((string)($user['totp_secret'] ?? ''));
                if ($stored === '' || !auth_totp_consume($uid, $stored, trim((string)($post['code'] ?? '')))) {
                    return ['ok' => false, 'message' => 'Enter a current code from your authenticator app.'];
                }
                disable2FA($uid);
                audit_log('customer.totp_disabled', ['object_type' => 'user', 'object_id' => (string)$uid, 'message' => 'Customer account removed its second factor']);
                return ['ok' => true, 'message' => 'Two-factor sign-in is off.'];
        }
        return ['ok' => false, 'message' => 'Unknown action.'];
    }
}

if (!function_exists('portal_account_change_password')) {
    /** @return array{ok:bool, message:string} */
    function portal_account_change_password(array $user, array $post): array
    {
        $current = (string)($post['current_password'] ?? '');
        $new = (string)($post['new_password'] ?? '');
        if (!auth_password_verify($current, (string)$user['password'])) {
            audit_log('customer.password_change', ['success' => false, 'object_type' => 'user', 'object_id' => (string)$user['id'],
                'message' => 'Customer password change refused: current password wrong']);
            return ['ok' => false, 'message' => 'Your current password is not correct.'];
        }
        if (strlen($new) < PORTAL_PASSWORD_MIN) {
            return ['ok' => false, 'message' => 'Choose a password of at least ' . PORTAL_PASSWORD_MIN . ' characters.'];
        }
        if ($new !== (string)($post['confirm_password'] ?? '')) {
            return ['ok' => false, 'message' => 'The new passwords do not match.'];
        }
        db()->prepare('UPDATE users SET password = ? WHERE id = ?')->execute([password_hash($new, PASSWORD_DEFAULT), (int)$user['id']]);
        auth_revoke_sessions((int)$user['id'], 'password changed', true);   // every other session ends
        audit_log('customer.password_change', ['object_type' => 'user', 'object_id' => (string)$user['id'], 'message' => 'Customer account changed its password']);
        return ['ok' => true, 'message' => 'Password changed. Any other sign-in of this account has ended.'];
    }
}
