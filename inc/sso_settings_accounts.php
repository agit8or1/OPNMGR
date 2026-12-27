<?php
/**
 * The "Accounts and access" card of the LDAP and SAML tabs of sso_settings.php: $acctCfg is sso_ldap_config() or
 * sso_saml_config(), $acctId the element id prefix (ldap or saml).
 */
if (!function_exists('sso_settings_render_accounts')) {
    /** @param array<string, mixed> $acctCfg */
    function sso_settings_render_accounts(array $acctCfg, string $acctId, callable $h, callable $checked): void
    {
        $acctMap = '';
        foreach ($acctCfg['role_map'] as $acctG => $acctR) {
            $acctMap .= "{$acctG} = {$acctR}\n";
        }
        ?>
<div class="card h-100">
    <div class="card-header"><h2 class="h5 mb-0">Accounts and access</h2></div>
    <div class="card-body">
        <div class="form-check mb-2">
            <input class="form-check-input" type="checkbox" name="local_login" value="1" id="<?php echo $acctId; ?>-local"<?php echo $checked($acctCfg['local_login']); ?>>
            <label class="form-check-label" for="<?php echo $acctId; ?>-local">Local password sign-in still allowed for everyone</label>
        </div>
        <p class="small text-muted">When cleared, only administrators can sign in with a local password (the break-glass path, always kept).</p>
        <div class="form-check mb-2">
            <input class="form-check-input" type="checkbox" name="link_by_email" value="1" id="<?php echo $acctId; ?>-link-email"<?php echo $checked($acctCfg['link_by_email']); ?>>
            <label class="form-check-label" for="<?php echo $acctId; ?>-link-email">Link an existing account by the e-mail address the <?php echo $acctId === 'ldap' ? 'directory' : 'IdP'; ?> states</label>
        </div>
        <div class="form-check mb-2">
            <input class="form-check-input" type="checkbox" name="auto_provision" value="1" id="<?php echo $acctId; ?>-provision"<?php echo $checked($acctCfg['auto_provision']); ?>>
            <label class="form-check-label" for="<?php echo $acctId; ?>-provision">Create accounts automatically (auto-provision)</label>
        </div>
        <div class="form-check mb-3">
            <input class="form-check-input" type="checkbox" name="role_sync" value="1" id="<?php echo $acctId; ?>-role-sync"<?php echo $checked($acctCfg['role_sync']); ?>>
            <label class="form-check-label" for="<?php echo $acctId; ?>-role-sync">Update the role from the group mapping at every sign-in</label>
        </div>
        <div class="mb-3">
            <label for="<?php echo $acctId; ?>-default-role" class="form-label">Role when no group maps</label>
            <select class="form-select" id="<?php echo $acctId; ?>-default-role" name="default_role">
                <option value="">None: do not create the account</option>
                <?php foreach (OPNMGR_ROLES_FOR_SSO as $acctRole): ?>
                    <option value="<?php echo $h($acctRole); ?>"<?php echo $acctCfg['default_role'] === $acctRole ? ' selected' : ''; ?>><?php echo $h($acctRole); ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="mb-0">
            <label for="<?php echo $acctId; ?>-role-map" class="form-label">Group to role mapping</label>
            <textarea class="form-control font-monospace" id="<?php echo $acctId; ?>-role-map" name="role_map" rows="4" placeholder="<?php echo $acctId === 'ldap' ? 'CN=OPNManager Admins,OU=Groups,DC=example,DC=com = admin&#10;NOC = technician' : 'opnmgr-admins = admin&#10;noc = technician'; ?>"><?php echo $h($acctMap); ?></textarea>
            <small class="text-muted">One "group = role" per line, compared without case; the most privileged match wins.<?php echo $acctId === 'ldap' ? ' A group can be named by its DN or by its first RDN value (the CN).' : ''; ?></small>
        </div>
    </div>
</div>
        <?php
    }
}
