<?php
/**
 * The LDAP tab of sso_settings.php (security.sso_saml_ldap).
 */
if (!function_exists('sso_settings_render_ldap')) {
    /** @param array<string, mixed> $ldapCfg */
    function sso_settings_render_ldap(array $ldapCfg, callable $h, callable $checked): void
    {
        ?>
<?php if (!sso_ldap_available()): ?>
    <div class="alert alert-warning" role="status" id="ldap-missing">LDAP support is not installed on this server (the PHP ldap extension, package php8.3-ldap). Settings can be saved, but nobody can sign in with the directory until it is installed.</div>
<?php endif; ?>
<form method="post" autocomplete="off">
    <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
    <input type="hidden" name="action" value="ldap_save">
    <div class="row g-3">
        <div class="col-lg-6">
            <div class="card h-100">
                <div class="card-header"><h2 class="h5 mb-0">Directory server</h2></div>
                <div class="card-body">
                    <div class="form-check form-switch mb-3">
                        <input class="form-check-input" type="checkbox" role="switch" name="enabled" value="1" id="ldap-enabled"<?php echo $checked($ldapCfg['enabled']); ?>>
                        <label class="form-check-label" for="ldap-enabled">Enable directory (LDAP / Active Directory) sign-in</label>
                    </div>
                    <div class="mb-3">
                        <label for="ldap-uri" class="form-label">Server</label>
                        <input type="text" class="form-control" id="ldap-uri" name="uri" maxlength="255" value="<?php echo $h($ldapCfg['uri']); ?>" placeholder="ldaps://dc1.example.com">
                        <small class="text-muted">ldaps://host[:port], or ldap://host[:port] with StartTLS. The server certificate is always verified.</small>
                    </div>
                    <div class="form-check mb-2">
                        <input class="form-check-input" type="checkbox" name="starttls" value="1" id="ldap-starttls"<?php echo $checked($ldapCfg['starttls']); ?>>
                        <label class="form-check-label" for="ldap-starttls">Use StartTLS with ldap://</label>
                    </div>
                    <div class="form-check mb-3">
                        <input class="form-check-input" type="checkbox" name="allow_plain" value="1" id="ldap-plain"<?php echo $checked($ldapCfg['allow_plain']); ?>>
                        <label class="form-check-label" for="ldap-plain">Allow unencrypted LDAP (passwords cross the network in clear text; not recommended)</label>
                    </div>
                    <div class="mb-3">
                        <label for="ldap-ca" class="form-label">CA certificate file (optional)</label>
                        <input type="text" class="form-control" id="ldap-ca" name="ca_file" maxlength="255" value="<?php echo $h($ldapCfg['ca_file']); ?>" placeholder="/etc/ssl/certs/corp-ca.pem">
                        <small class="text-muted">An absolute path on this server. Empty uses the system's trusted CAs.</small>
                    </div>
                    <div class="mb-3">
                        <label for="ldap-bind-dn" class="form-label">Bind DN (service account)</label>
                        <input type="text" class="form-control" id="ldap-bind-dn" name="bind_dn" maxlength="512" value="<?php echo $h($ldapCfg['bind_dn']); ?>" placeholder="CN=opnmgr-svc,OU=Service,DC=example,DC=com">
                        <small class="text-muted">Empty searches anonymously.</small>
                    </div>
                    <div class="mb-3">
                        <label for="ldap-bind-pw" class="form-label">Bind password</label>
                        <input type="password" class="form-control" id="ldap-bind-pw" name="bind_password" maxlength="1024" autocomplete="new-password"
                               placeholder="<?php echo $ldapCfg['bind_password'] !== '' ? 'Stored (encrypted). Leave empty to keep it.' : 'Not set'; ?>">
                        <?php if ($ldapCfg['bind_password'] !== ''): ?>
                            <div class="form-check mt-2">
                                <input class="form-check-input" type="checkbox" name="clear_bind_password" value="1" id="ldap-clear-pw">
                                <label class="form-check-label" for="ldap-clear-pw">Remove the stored password</label>
                            </div>
                        <?php endif; ?>
                    </div>
                    <div class="mb-3">
                        <label for="ldap-base" class="form-label">User search base</label>
                        <input type="text" class="form-control" id="ldap-base" name="base_dn" maxlength="512" value="<?php echo $h($ldapCfg['base_dn']); ?>" placeholder="OU=Staff,DC=example,DC=com">
                    </div>
                    <div class="mb-3">
                        <label for="ldap-filter" class="form-label">User filter</label>
                        <input type="text" class="form-control font-monospace" id="ldap-filter" name="user_filter" maxlength="512" value="<?php echo $h($ldapCfg['user_filter']); ?>">
                        <small class="text-muted">{username} is replaced by the escaped user name. Exactly one entry must match.</small>
                    </div>
                    <div class="row g-2">
                        <div class="col-sm-3 mb-3">
                            <label for="ldap-id-attr" class="form-label">Unique id</label>
                            <input type="text" class="form-control" id="ldap-id-attr" name="id_attr" maxlength="64" value="<?php echo $h($ldapCfg['id_attr']); ?>">
                        </div>
                        <div class="col-sm-3 mb-3">
                            <label for="ldap-email-attr" class="form-label">E-mail</label>
                            <input type="text" class="form-control" id="ldap-email-attr" name="email_attr" maxlength="64" value="<?php echo $h($ldapCfg['email_attr']); ?>">
                        </div>
                        <div class="col-sm-3 mb-3">
                            <label for="ldap-group-attr" class="form-label">Groups</label>
                            <input type="text" class="form-control" id="ldap-group-attr" name="group_attr" maxlength="64" value="<?php echo $h($ldapCfg['group_attr']); ?>">
                        </div>
                        <div class="col-sm-3 mb-3">
                            <label for="ldap-timeout" class="form-label">Timeout (s)</label>
                            <input type="number" class="form-control" id="ldap-timeout" name="timeout" min="1" max="30" value="<?php echo (int)$ldapCfg['timeout']; ?>">
                        </div>
                    </div>
                    <div class="mb-0">
                        <label for="ldap-label" class="form-label">Name on the sign-in page</label>
                        <input type="text" class="form-control" id="ldap-label" name="label" maxlength="64" value="<?php echo $h($ldapCfg['label']); ?>">
                    </div>
                </div>
            </div>
        </div>
        <div class="col-lg-6">
            <?php sso_settings_render_accounts($ldapCfg, 'ldap', $h, $checked); ?>
        </div>
    </div>
    <div class="d-flex gap-2 mt-3">
        <button type="submit" class="btn btn-primary"><i class="fas fa-save me-2" aria-hidden="true"></i>Save</button>
    </div>
</form>
<form method="post" class="mt-2">
    <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
    <input type="hidden" name="action" value="ldap_test">
    <button type="submit" class="btn btn-outline-secondary"><i class="fas fa-plug me-2" aria-hidden="true"></i>Test the saved directory</button>
</form>
        <?php
    }
}
