<?php
/**
 * The SAML tab of sso_settings.php (security.sso_saml_ldap).
 */
if (!function_exists('sso_settings_render_saml')) {
    /** @param array<string, mixed> $samlCfg */
    function sso_settings_render_saml(array $samlCfg, callable $h, callable $checked): void
    {
        $samlStored = sso_settings_rows('saml');
        ?>
<?php if (!sso_saml_available()): ?>
    <div class="alert alert-warning" role="status" id="saml-missing">The SAML library is not installed on this server (run composer install).</div>
<?php endif; ?>
<div class="card mb-3">
    <div class="card-header"><h2 class="h5 mb-0">This service provider</h2></div>
    <div class="card-body">
        <?php if ($samlCfg['acs_url'] === ''): ?>
            <p class="mb-0 text-muted">Set the server URL (Settings) or the base URL below first: the ACS URL and entity ID are made from it.</p>
        <?php else: ?>
            <dl class="row mb-0">
                <dt class="col-sm-3">Entity ID</dt><dd class="col-sm-9"><code><?php echo $h($samlCfg['sp_entity_id']); ?></code></dd>
                <dt class="col-sm-3">ACS URL (HTTP-POST)</dt><dd class="col-sm-9"><code><?php echo $h($samlCfg['acs_url']); ?></code></dd>
                <dt class="col-sm-3">Metadata</dt><dd class="col-sm-9"><a href="/saml_metadata.php?download=1">Download the SP metadata</a></dd>
            </dl>
        <?php endif; ?>
    </div>
</div>
<form method="post" autocomplete="off">
    <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
    <input type="hidden" name="action" value="saml_save">
    <div class="row g-3">
        <div class="col-lg-6">
            <div class="card h-100">
                <div class="card-header"><h2 class="h5 mb-0">Identity provider</h2></div>
                <div class="card-body">
                    <div class="form-check form-switch mb-3">
                        <input class="form-check-input" type="checkbox" role="switch" name="enabled" value="1" id="saml-enabled"<?php echo $checked($samlCfg['enabled']); ?>>
                        <label class="form-check-label" for="saml-enabled">Enable SAML sign-in</label>
                    </div>
                    <div class="mb-3">
                        <label for="saml-metadata" class="form-label">IdP metadata (optional)</label>
                        <textarea class="form-control font-monospace" id="saml-metadata" name="idp_metadata" rows="3" placeholder="Paste the IdP's metadata XML to fill the three fields below"></textarea>
                    </div>
                    <div class="mb-3">
                        <label for="saml-idp-entity" class="form-label">IdP entity ID</label>
                        <input type="text" class="form-control" id="saml-idp-entity" name="idp_entity_id" maxlength="255" value="<?php echo $h($samlCfg['idp_entity_id']); ?>">
                    </div>
                    <div class="mb-3">
                        <label for="saml-idp-sso" class="form-label">IdP sign-in URL (HTTP-Redirect)</label>
                        <input type="url" class="form-control" id="saml-idp-sso" name="idp_sso_url" maxlength="1024" value="<?php echo $h($samlCfg['idp_sso_url']); ?>">
                    </div>
                    <div class="mb-3">
                        <label for="saml-idp-cert" class="form-label">IdP signing certificate(s)</label>
                        <textarea class="form-control font-monospace" id="saml-idp-cert" name="idp_cert" rows="4" placeholder="-----BEGIN CERTIFICATE-----"><?php echo $h(implode('', $samlCfg['idp_certs'])); ?></textarea>
                        <small class="text-muted">PEM. Several certificates (a rollover) are all accepted. RSA, 2048 bits or more.</small>
                    </div>
                    <div class="form-check mb-3">
                        <input class="form-check-input" type="checkbox" name="want_messages_signed" value="1" id="saml-msg-signed"<?php echo $checked($samlCfg['want_messages_signed']); ?>>
                        <label class="form-check-label" for="saml-msg-signed">Also require the whole Response to be signed</label>
                        <div class="small text-muted">Signed assertions are always required.</div>
                    </div>
                    <div class="row g-2">
                        <div class="col-sm-6 mb-3">
                            <label for="saml-base" class="form-label">Base URL (optional)</label>
                            <input type="url" class="form-control" id="saml-base" name="base_url" maxlength="255" value="<?php echo $h($samlStored['sso_saml_base_url'] ?? ''); ?>" placeholder="<?php echo $h($samlCfg['base_url'] !== '' ? $samlCfg['base_url'] : 'https://manager.example.com'); ?>">
                        </div>
                        <div class="col-sm-6 mb-3">
                            <label for="saml-sp-entity" class="form-label">SP entity ID (optional)</label>
                            <input type="text" class="form-control" id="saml-sp-entity" name="sp_entity_id" maxlength="255" value="<?php echo $h($samlStored['sso_saml_sp_entity_id'] ?? ''); ?>" placeholder="<?php echo $h($samlCfg['sp_entity_id']); ?>">
                        </div>
                    </div>
                    <div class="mb-3">
                        <label for="saml-nameid" class="form-label">NameID format requested</label>
                        <select class="form-select" id="saml-nameid" name="nameid_format">
                            <?php foreach (SSO_SAML_NAMEID_FORMATS as $samlFmt): ?>
                                <option value="<?php echo $h($samlFmt); ?>"<?php echo $samlCfg['nameid_format'] === $samlFmt ? ' selected' : ''; ?>><?php echo $h(substr($samlFmt, strrpos($samlFmt, ':') + 1)); ?></option>
                            <?php endforeach; ?>
                        </select>
                        <small class="text-muted">The NameID identifies the person; transient NameIDs are refused.</small>
                    </div>
                    <div class="row g-2">
                        <div class="col-sm-4 mb-3">
                            <label for="saml-email-attr" class="form-label">E-mail attribute</label>
                            <input type="text" class="form-control" id="saml-email-attr" name="email_attr" maxlength="255" value="<?php echo $h($samlCfg['email_attr']); ?>">
                        </div>
                        <div class="col-sm-4 mb-3">
                            <label for="saml-group-attr" class="form-label">Group attribute</label>
                            <input type="text" class="form-control" id="saml-group-attr" name="group_attr" maxlength="255" value="<?php echo $h($samlCfg['group_attr']); ?>">
                        </div>
                        <div class="col-sm-4 mb-3">
                            <label for="saml-user-attr" class="form-label">User name attribute</label>
                            <input type="text" class="form-control" id="saml-user-attr" name="username_attr" maxlength="255" value="<?php echo $h($samlCfg['username_attr']); ?>">
                        </div>
                    </div>
                    <div class="mb-3">
                        <label for="saml-mfa" class="form-label">Second factor</label>
                        <select class="form-select" id="saml-mfa" name="mfa_mode">
                            <option value="local_totp"<?php echo $samlCfg['mfa_mode'] === 'local_totp' ? ' selected' : ''; ?>>Still require local two-factor (default)</option>
                            <option value="idp_authn_context"<?php echo $samlCfg['mfa_mode'] === 'idp_authn_context' ? ' selected' : ''; ?>>Accept the IdP's multi-factor sign-in (listed AuthnContextClassRef)</option>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label for="saml-mfa-ctx" class="form-label">AuthnContextClassRef values that mean multi-factor</label>
                        <textarea class="form-control font-monospace" id="saml-mfa-ctx" name="mfa_contexts" rows="2" placeholder="http://schemas.microsoft.com/claims/multipleauthn"><?php echo $h(implode("\n", $samlCfg['mfa_contexts'])); ?></textarea>
                    </div>
                    <div class="mb-0">
                        <label for="saml-label" class="form-label">Button label</label>
                        <input type="text" class="form-control" id="saml-label" name="label" maxlength="64" value="<?php echo $h($samlCfg['label']); ?>">
                    </div>
                </div>
            </div>
        </div>
        <div class="col-lg-6">
            <?php sso_settings_render_accounts($samlCfg, 'saml', $h, $checked); ?>
        </div>
    </div>
    <div class="d-flex gap-2 mt-3">
        <button type="submit" class="btn btn-primary"><i class="fas fa-save me-2" aria-hidden="true"></i>Save</button>
    </div>
</form>
        <?php
    }
}
