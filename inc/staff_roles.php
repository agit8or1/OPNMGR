<?php
/**
 * Who may sign in: staff only (3.150.0, docs/CUSTOMER_PORTAL.md).
 *
 * OPNManager is a staff-only tool. The read-only customer portal of 3.149.0 was removed by owner decision, with no
 * option to turn it back on. Old users rows with role 'customer' are kept (audit history, customer association) but
 * are retired identities: they are refused at every sign-in path (password, second factor, OpenID Connect, LDAP, SAML,
 * API token) and an existing session of one ends on its next request. A role that is neither staff nor retired is
 * treated exactly the same way. Nothing ever maps a non-staff role to a staff one.
 *
 * Loaded by inc/auth.php and inc/permissions.php; free of other dependencies so either can load it first.
 */

if (!defined('OPNMGR_ROLES')) {
    /** The staff roles: the only roles that can sign in or hold a capability. */
    define('OPNMGR_ROLES', ['admin', 'technician', 'readonly']);
}

if (!defined('OPNMGR_RETIRED_ROLES')) {
    /** Roles that may still exist on old users rows but can never sign in again. Never offered in any role selector. */
    define('OPNMGR_RETIRED_ROLES', ['customer']);
}

if (!function_exists('opnmgr_is_staff_role')) {
    /** Whether a role is one of the staff roles. Anything else (retired, unknown, empty, not a string) is not. */
    function opnmgr_is_staff_role(mixed $role): bool
    {
        return is_string($role) && in_array($role, OPNMGR_ROLES, true);
    }
}

if (!function_exists('opnmgr_audit_retired_identity')) {
    /**
     * Record that a non-staff identity was refused. The caller always answers exactly as it would for a wrong password
     * or a missing account, so the response reveals nothing; only the audit trail says why.
     */
    function opnmgr_audit_retired_identity(int $userId, ?string $username, string $where, ?string $role): void
    {
        if (!function_exists('audit_log')) {
            return;
        }
        try {
            audit_log('authz.retired_identity_denied', [
                'success'     => false,
                'object_type' => 'user',
                'object_id'   => (string)$userId,
                'user_id'     => $userId,
                'username'    => $username,
                'message'     => 'Sign-in refused: role is not a staff role (' . $where . ')',
                'metadata'    => ['role' => in_array($role, OPNMGR_RETIRED_ROLES, true) ? $role : 'unknown', 'path' => $where],
            ]);
        } catch (Throwable $e) {
            error_log('OPNMGR: could not audit a retired identity refusal: ' . $e->getMessage());
        }
    }
}
