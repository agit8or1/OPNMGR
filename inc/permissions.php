<?php
/**
 * OPNMGR Role-Based Access Control
 *
 * Permissions are defined once, here, as a capability => roles matrix. Pages
 * and endpoints ask `can('backup.restore')` rather than testing role strings
 * inline, so the answer to "who is allowed to do X" lives in one readable table
 * instead of being scattered across sixty files.
 *
 * OPNMGR is self-hosted software for an MSP's own staff, and staff only.
 * Customers are organisational containers for grouping firewalls; they have
 * no logins. The 3.149.0 customer portal was removed in 3.150.0 (owner
 * decision, docs/CUSTOMER_PORTAL.md): role 'customer' is a retired role
 * (OPNMGR_RETIRED_ROLES, inc/staff_roles.php) that holds no capability and
 * cannot sign in. There is no reseller role.
 *
 * Roles
 * -----
 *   admin      Full access: users, settings, secrets, raw shell, restores.
 *   technician Day-to-day operations across the managed fleet: monitoring,
 *              diagnostics, approved commands, backups, updates. No
 *              application-wide security, settings or user administration.
 *   readonly   View and report only. No action that changes anything.
 *
 * @since 3.12.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/staff_roles.php';   // OPNMGR_ROLES, OPNMGR_RETIRED_ROLES, opnmgr_is_staff_role()

if (!function_exists('opnmgr_permission_matrix')) {
    /**
     * capability => roles allowed to exercise it.
     *
     * 'admin' is listed explicitly rather than being implied, so that reading a
     * single row tells you the whole answer.
     *
     * @return array<string, string[]>
     */
    function opnmgr_permission_matrix(): array {
        $all        = ['admin', 'technician', 'readonly'];
        $operators  = ['admin', 'technician'];
        $adminOnly  = ['admin'];

        return [
            // --- viewing -----------------------------------------------------
            'dashboard.view'        => $all,       // own dashboard layouts, favourites and filters (3.103.0)
            'firewall.view'         => $all,
            'customer.view'         => $all,
            'site.view'             => $all,
            'backup.view'           => $all,
            'report.view'           => $all,
            'alert.view'            => $all,
            'audit.view'            => $all,
            'command.view'          => $all,
            'health.view'           => $all,
            'drift.view'            => $all,
            'config.search'         => $all,

            // --- fleet operations --------------------------------------------
            'firewall.manage'       => $operators,  // add, edit, tag, assign
            'firewall.enroll'       => $operators,
            'firewall.delete'       => $adminOnly,  // destroys history

            'customer.manage'       => $operators,
            'group.manage'          => $operators,  // firewall groups: create, rename, delete, members (within customer scope)
            'site.manage'           => $operators,
            // Guided onboarding (onboarding.php, 3.150.0): import, validate, apply, cancel and roll back batches, and
            // blueprints, within customer scope. Read-only users have no onboarding access at all.
            'onboarding.manage'     => $operators,
            // Customer handover (offboarding.php): legal hold, consented export, drain, revocation, receipt. Revokes
            // tokens and disables agents, so administrators only.
            'customer.offboard'     => $adminOnly,

            'command.diagnostic'    => $operators,  // LOW risk structured actions
            'command.operational'   => $operators,  // MEDIUM risk structured actions
            'command.privileged'    => $adminOnly,  // HIGH/CRITICAL structured actions
            'command.raw'           => $adminOnly,  // free-form shell
            'command.cancel'        => $operators,

            'backup.create'         => $operators,
            'backup.download'       => $operators,
            'backup.restore'        => $adminOnly,  // overwrites a live firewall
            'backup.delete'         => $adminOnly,

            'update.check'          => $operators,
            'update.install'        => $operators,
            'update.schedule'       => $operators,
            'agent.update'          => $operators,
            'agent.rollout_override' => $adminOnly, // a manual agent update the rollout stage holds, with a reason (audited, 3.150.0)
            'agent.restart'         => $operators,

            'tunnel.open'           => $operators,
            'tunnel.close'          => $operators,

            'drift.acknowledge'     => $operators,
            'drift.set_baseline'    => $operators,
            // Change calendar (3.150.0, change_calendar.php): viewing is open to every role; recording or cancelling a
            // freeze or blackout, and an emergency override that lets one deployment through a freeze (reason, expiry,
            // audited), are administrator decisions.
            'change.view'           => $all,
            'change.freeze'         => $adminOnly,
            'change.override'       => $adminOnly,

            'alert.manage'          => $operators,
            'alert.acknowledge'     => $operators,
            'maintenance.manage'    => $operators,

            // --- mixed fleet, templates, VPN, reports, integrations (3.79) -----
            'platform.view'         => $all,
            'platform.validate'     => $adminOnly,  // record a lab validation
            'template.view'         => $all,
            'template.manage'       => $operators,  // drafts, assignments, variables
            'template.publish'      => $operators,
            'template.exception'    => $operators,
            'template.approve'      => $adminOnly,  // approve a concrete plan
            'template.apply'        => $adminOnly,  // write to firewalls
            'vpn.view'              => $all,
            'vpn.diagnose'          => $operators,  // run bounded probes
            'vpn.manage'            => $operators,  // pairing / corrections
            'vpn.configure'         => $operators,  // remote access: set up, add / rotate / revoke clients (3.95.0); applying stays template.approve + template.apply
            'cert.manage'           => $operators,  // firewall certificates through ACME: configure and plan (cert.firewall_acme); applying stays template.approve + template.apply
            // Rule analysis (rule_analysis.php): suppress findings (owner, reason, review date, expiry) and create draft
            // optimisation plans in the policy pipeline; approving and applying stays template.approve + template.apply.
            // Viewing the analysis needs config.search, like the rule viewer.
            'rules.optimize'        => $operators,
            // Circuits and lifecycle (3.150.0, docs/CIRCUITS.md, docs/LIFECYCLE_CAPACITY.md), all within customer scope.
            'circuit.view'          => $all,        // circuit inventory, ISP dashboard, dispute report preview and downloads
            'circuit.manage'        => $operators,  // create / edit / retire circuits, link firewalls, test policy, keep dispute reports
            'lifecycle.manage'      => $operators,  // model, serial, limits and dated lifecycle entries of a firewall
            'lifecycle.catalog'     => $adminOnly,  // installation-wide vendor end-of-life catalog (applies to every customer)
            'report.generate'       => $operators,
            'report.manage'         => $operators,  // schedules, recipients
            'report.deliver'        => $adminOnly,  // enable delivery / share links
            'integration.view'      => $operators,
            'integration.replay'    => $operators,

            'bulk.operate'          => $operators,  // bulk safe operations
            'bulk.privileged'       => $adminOnly,  // bulk high-risk operations

            // --- application administration -----------------------------------
            'user.manage'           => $adminOnly,
            'role.manage'           => $adminOnly,
            'settings.manage'       => $adminOnly,
            'dashboard.templates'   => $adminOnly,  // shared dashboard templates: create, version, assign to roles (3.103.0)
            'secret.manage'         => $adminOnly,
            'ai.manage'             => $adminOnly,
            'integration.manage'    => $adminOnly,
            // Agit8or Connect connected applications (3.86.0)
            'connect.view'          => $operators,  // list connections, status, activity
            'connect.manage'        => $adminOnly,  // enable Connect, pair, test, suspend/resume, rotate keys, retry
            'connect.approve'       => $adminOnly,  // approve a pairing and the scopes granted to the peer
            'connect.map'           => $adminOnly,  // map customers to the peer (tenant grants)
            'connect.revoke'        => $adminOnly,  // revoke / disconnect, kill switch
            'security.manage'       => $adminOnly,
            // Security Center (3.88.0)
            'security.view'             => $all,        // Security Center pages, IP lookup / block explanation
            'security.feeds'            => $adminOnly,  // threat-intelligence providers: enable, refresh, test, versions, custom feeds
            'security.feed_credentials' => $adminOnly,  // set or remove a feed's API key
            'security.lists'            => $operators,  // manual block and allow entries (within customer scope)
            'security.profiles'         => $operators,  // security profiles: drafts, publish, assign, overrides, deploy plans (3.97.0)
            'security.profile_override' => $adminOnly,  // override a protection a profile marks mandatory
            'security.emergency_block'  => $operators,  // emergency block an address on firewalls in scope, and undo it (3.98.0)
            'security.emergency_permanent' => $adminOnly, // a permanent emergency block
            'security.exposure_accept'  => $operators,  // exposure: assess now, accept a risk (reason, owner, expiry) and withdraw it (3.99.0)
            // Security Center > Installation: this installation's own host posture (file modes, PHP settings, keys, accounts,
            // credentials) and its exceptions. Installation-wide, not customer-scoped, so administrators only: a scoped
            // technician or a read-only user must not see host diagnostics of the whole installation.
            'security.installation'     => $adminOnly,  // view, recheck and export the installation posture; add and withdraw its exceptions
            // Rule lifecycle (inc/rule_lifecycle.php, inc/rule_access.php, rule_lifecycle.php): read, then plan, then approve.
            'rule.lifecycle.view'   => $all,        // rule records, review queue, temporary access, redacted evidence export (scoped)
            'rule.metadata.manage'  => $operators,  // record owner, justification, ticket, authorisation, review and expiry; renew; archive
            'rule.recertify'        => $operators,  // decide and delegate reviews; a removal is only PLANNED (template.manage), never applied
            'rule.access.request'   => $operators,  // request temporary access (plans activation + reversion), re-plan, cancel before activation
            'rule.access.approve'   => $adminOnly,  // approve (with template.approve + template.apply), reject, re-check unresolved, plan removal
            'system.maintenance'    => $adminOnly,
            'system.recovery'       => $adminOnly,  // manager recovery: readiness, off-host copies, pause/resume, dispatch take-over (3.150.0)
        ];
    }
}

if (!function_exists('current_role')) {
    /**
     * Role of the signed-in user, or null when not signed in.
     *
     * Only a staff role is ever returned. A retired role ('customer') or an
     * unknown value answers null, exactly like no session: it is never folded
     * into a staff role, so can() denies it everything (fail closed). Before
     * 3.150.0 an unknown value fell back to 'readonly'.
     */
    function current_role(): ?string {
        if (!isset($_SESSION['user_id'])) {
            return null;
        }
        // The role as the database has it now, not as it was at login. auth_sync_session() also ends the session of
        // a non-staff account.
        if (function_exists('auth_sync_session') && !auth_sync_session()) {
            return null;
        }
        $role = $_SESSION['role'] ?? null;
        return opnmgr_is_staff_role($role) ? $role : null;
    }
}

if (!function_exists('can')) {
    /**
     * Whether the signed-in user holds a capability.
     *
     * An unknown capability returns false and is logged: a typo in a permission
     * name must deny access, never grant it.
     *
     * @param string $capability e.g. 'backup.restore'
     */
    function can(string $capability): bool {
        $role = current_role();
        if ($role === null) {
            return false;
        }

        $matrix = opnmgr_permission_matrix();

        if (!isset($matrix[$capability])) {
            error_log("OPNMGR: unknown permission '{$capability}' checked - denying by default");
            return false;
        }

        return in_array($role, $matrix[$capability], true);
    }
}

if (!function_exists('require_permission')) {
    /**
     * Enforce a capability, or terminate the request.
     *
     * Answers JSON for API/AJAX callers and redirects browsers, matching the
     * existing behaviour of requireLogin().
     *
     * @param string $capability
     * @param array  $context Extra audit context (firewall_id, object_id, ...)
     */
    function require_permission(string $capability, array $context = []): void {
        if (function_exists('requireLogin')) {
            requireLogin();
        }

        if (can($capability)) {
            return;
        }

        audit_log('authz.denied', array_merge($context, [
            'success'  => false,
            'message'  => sprintf(
                'Role "%s" denied capability "%s"',
                current_role() ?? 'anonymous',
                $capability
            ),
            'metadata' => ['capability' => $capability],
        ]));

        $wantsJson = str_contains($_SERVER['REQUEST_URI'] ?? '', '/api/')
            || str_contains($_SERVER['REQUEST_URI'] ?? '', '/ajax/')
            || str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json')
            || strtolower($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'xmlhttprequest';

        if ($wantsJson) {
            http_response_code(403);
            header('Content-Type: application/json');
            echo json_encode([
                'success' => false,
                'message' => 'Your role does not permit this operation',
            ]);
            exit;
        }

        http_response_code(403);
        if (function_exists('render_permission_denied')) {
            render_permission_denied($capability);
            exit;
        }
        header('Location: /dashboard.php?denied=' . urlencode($capability));
        exit;
    }
}

if (!function_exists('role_label')) {
    /**
     * Human-readable role name for the UI.
     */
    function role_label(?string $role): string {
        return match ($role) {
            'admin'      => 'Administrator',
            'technician' => 'Technician',
            'readonly'   => 'Read Only',
            'customer'   => 'Customer (retired)',
            default      => 'Unknown',
        };
    }
}

if (!function_exists('role_description')) {
    /**
     * One-line explanation shown on the user administration screen.
     */
    function role_description(string $role): string {
        return match ($role) {
            'admin'      => 'Full access, including users, settings, secrets, raw shell commands and configuration restores.',
            'technician' => 'Day-to-day fleet operations: monitoring, diagnostics, approved commands, backups and updates. No application administration.',
            'readonly'   => 'View dashboards, firewalls, reports and audit history. Cannot change anything.',
            'customer'   => 'Retired customer portal account (removed in 3.150.0). Cannot sign in.',
            default      => '',
        };
    }
}

if (!function_exists('capabilities_for_role')) {
    /**
     * Every capability a role holds. Used by the role matrix screen and tests.
     *
     * @return string[]
     */
    function capabilities_for_role(string $role): array {
        $held = [];
        foreach (opnmgr_permission_matrix() as $capability => $roles) {
            if (in_array($role, $roles, true)) {
                $held[] = $capability;
            }
        }
        sort($held);
        return $held;
    }
}

if (!function_exists('risk_to_capability')) {
    /**
     * Map a structured command's risk level onto the capability it needs.
     *
     * Keeps api/queue_action.php from re-deciding policy: the catalogue says how
     * dangerous an action is, and this says who may run something that
     * dangerous.
     */
    function risk_to_capability(string $risk): string {
        return match (strtoupper($risk)) {
            'LOW'            => 'command.diagnostic',
            'MEDIUM'         => 'command.operational',
            'HIGH', 'CRITICAL' => 'command.privileged',
            default          => 'command.privileged',
        };
    }
}

if (!function_exists('sanitize_role')) {
    /**
     * Validate a role coming from a form.
     *
     * users.php previously wrote $_POST['role'] straight into the UPDATE, with
     * no allow-list at all.
     *
     * @param mixed  $value
     * @param string $default Role used when the input is not recognised
     */
    function sanitize_role($value, string $default = 'readonly'): string {
        $value = is_string($value) ? strtolower(trim($value)) : '';

        // Accept the pre-3.12 value so an old bookmarked form still works.
        if ($value === 'user') {
            $value = 'technician';
        }

        return in_array($value, OPNMGR_ROLES, true) ? $value : $default;
    }
}

if (!function_exists('role_for_update')) {
    /**
     * The role to store when an administrator edits an account. A staff account gets the submitted role through
     * sanitize_role() (never 'customer'). A retired or unknown-role account keeps its role: editing it can neither
     * turn it into staff nor change what it is, so a retired identity is never mapped to a staff role by accident.
     * Give that person a new staff account instead.
     *
     * @param mixed $submitted
     */
    function role_for_update(?string $currentRole, $submitted): string {
        if ($currentRole !== null && !opnmgr_is_staff_role($currentRole)) {
            return $currentRole;
        }
        return sanitize_role($submitted);
    }
}

if (!function_exists('render_role_options')) {
    /**
     * <option> list for a role selector.
     *
     * @param string|null $selected Currently assigned role
     */
    function render_role_options(?string $selected = null): string {
        $html = '';
        foreach (OPNMGR_ROLES as $role) {
            $html .= sprintf(
                '<option value="%s"%s title="%s">%s</option>',
                htmlspecialchars($role),
                $selected === $role ? ' selected' : '',
                htmlspecialchars(role_description($role)),
                htmlspecialchars(role_label($role))
            );
        }
        return $html;
    }
}

if (!function_exists('role_badge_class')) {
    /**
     * Bootstrap badge colour for a role, so the users table reads at a glance.
     */
    function role_badge_class(?string $role): string {
        return match ($role) {
            'admin'      => 'danger',
            'technician' => 'primary',
            'readonly'   => 'secondary',
            default      => 'secondary',
        };
    }
}
