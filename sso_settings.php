<?php
/**
 * Single sign-on settings (security.sso, security.sso_saml_ldap, docs/SSO.md): one tab each for OpenID Connect,
 * LDAP / Active Directory and SAML 2.0.
 *
 * Administrators only (settings.manage). Secrets (the OIDC client secret, the LDAP bind password) are stored encrypted
 * (save_secret_setting) and never sent back to the browser; an empty secret field keeps the stored one. Every change
 * is audited by save_setting. The LDAP and SAML tabs are in inc/sso_settings_{ldap,saml}.php, saved by
 * inc/sso_settings_save.php.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/sso_oidc.php';
require_once __DIR__ . '/inc/sso_settings_save.php';
require_once __DIR__ . '/inc/sso_settings_accounts.php';
require_once __DIR__ . '/inc/sso_settings_ldap.php';
require_once __DIR__ . '/inc/sso_settings_saml.php';
require_permission('settings.manage');

$errors = [];
$notice = '';
$test = null;
$cfg = sso_oidc_config();
$tabs = ['oidc' => 'OpenID Connect', 'ldap' => 'LDAP / Active Directory', 'saml' => 'SAML 2.0'];
// The tab and the method are always one of the fixed keys, never the request's own string.
$tab = 'oidc';
foreach (array_keys($tabs) as $tk) {
    if (($_GET['tab'] ?? '') === $tk) {
        $tab = $tk;
    }
}
$action = (string)($_POST['action'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors[] = 'The form expired. Reload the page and try again.';
    } elseif (in_array($action, ['ldap_save', 'saml_save'], true)) {
        $tab = $action === 'ldap_save' ? 'ldap' : 'saml';
        try {
            $errors = $tab === 'ldap' ? sso_settings_save_ldap($_POST) : sso_settings_save_saml($_POST);
        } catch (Throwable $e) {
            error_log('OPNMGR: ' . $tab . ' sign-in settings not saved: ' . $e->getMessage());
            $errors = ['The settings could not be saved: ' . ($e instanceof OpnmgrCryptoUnavailable
                ? 'the master key needed to encrypt the bind password is not available.' : 'database error.')];
        }
        if (!$errors) {
            header('Location: /sso_settings.php?tab=' . $tab . '&saved=1');
            exit;
        }
    } elseif ($action === 'ldap_test') {
        $tab = 'ldap';
        $test = sso_ldap_test(sso_ldap_config());
        audit_log('settings.sso_test', ['success' => $test['ok'], 'message' => 'Directory (LDAP) test: ' . $test['text']]);
    } elseif ($action === 'identity_unlink') {
        $method = '';
        foreach (SSO_METHODS as $m) {
            if (($_POST['method'] ?? '') === $m) {
                $method = $m;
            }
        }
        $uid = (int)($_POST['user_id'] ?? 0);
        if ($method !== '' && $uid > 0 && sso_identity_unlink($uid, $method)) {
            header('Location: /sso_settings.php?tab=' . $method . '&saved=unlinked');
            exit;
        }
        $errors[] = 'That account is not linked.';
    } elseif ($action === 'unlink') {
        $uid = (int)($_POST['user_id'] ?? 0);
        if ($uid > 0 && sso_oidc_unlink($uid)) {
            header('Location: /sso_settings.php?saved=unlinked');
            exit;
        }
        $errors[] = 'That account is not linked.';
    } elseif (($_POST['action'] ?? '') === 'test') {
        [$doc, $err] = sso_oidc_discover($cfg);
        if ($doc === null) {
            $test = ['ok' => false, 'text' => $err];
        } else {
            [$jwks, $jerr] = sso_oidc_get_json((string)$doc['jwks_uri'], $cfg['allow_internal']);
            $n = is_array($jwks['keys'] ?? null) ? count($jwks['keys']) : 0;
            $test = $jwks === null || $n === 0
                ? ['ok' => false, 'text' => 'Discovery worked, but the key set could not be read: ' . ($jerr !== '' ? $jerr : 'no keys')]
                : ['ok' => true, 'text' => "Discovery and key set read: {$n} signing key(s); token endpoint authentication "
                    . sso_oidc_token_auth_method($doc) . '.'];
        }
        audit_log('settings.sso_test', ['success' => $test['ok'], 'message' => 'Single sign-on provider test: ' . $test['text']]);
    } elseif (($_POST['action'] ?? '') === 'save') {
        $in = fn(string $k): string => trim((string)($_POST[$k] ?? ''));
        $on = fn(string $k): string => !empty($_POST[$k]) ? '1' : '0';
        $issuer = $in('issuer');
        $redirect = $in('redirect_uri');
        $clientId = $in('client_id');
        $secret = (string)($_POST['client_secret'] ?? '');
        $skew = $in('clock_skew') === '' ? SSO_OIDC_DEFAULT_SKEW : (int)$in('clock_skew');
        $roleMapRaw = str_replace("\r\n", "\n", (string)($_POST['role_map'] ?? ''));
        $defaultRole = $in('default_role');
        $mfaMode = $in('mfa_mode') === 'idp_amr' ? 'idp_amr' : 'local_totp';

        if ($issuer !== '' && !preg_match('~^https://[^/?#\s]+(/[^?#\s]*)?$~', $issuer)) {
            $errors[] = 'The issuer must be an https URL without a query or fragment.';
        }
        if ($redirect !== '' && !preg_match('#^https://[^\s]+$#', $redirect)) {
            $errors[] = 'The redirect URI must be an https URL.';
        }
        if (strlen($clientId) > 255 || strlen($secret) > 1024 || mb_strlen($in('label')) > 64) {
            $errors[] = 'A value is too long.';
        }
        if ($skew < 0 || $skew > SSO_OIDC_MAX_SKEW) {
            $errors[] = 'The clock skew must be between 0 and ' . SSO_OIDC_MAX_SKEW . ' seconds.';
        }
        if ($defaultRole !== '' && !in_array($defaultRole, OPNMGR_ROLES_FOR_SSO, true)) {
            $errors[] = 'Unknown default role.';
        }
        $badLines = [];
        foreach (explode("\n", $roleMapRaw) as $line) {
            $t = trim($line);
            if ($t !== '' && $t[0] !== '#' && sso_oidc_parse_role_map($t) === []) {
                $badLines[] = $t;
            }
        }
        if ($badLines) {
            $errors[] = 'Role mapping lines must read "group = role" with a role of admin, technician or readonly: '
                . implode('; ', array_slice($badLines, 0, 3));
        }
        $hasSecret = $secret !== '' || ($cfg['client_secret'] !== '' && empty($_POST['clear_secret']));
        $effectiveRedirect = $redirect !== '' ? $redirect : (opnmgr_server_url() !== '' ? opnmgr_server_url() . '/sso_callback.php' : '');
        if (!empty($_POST['enabled']) && ($issuer === '' || $clientId === '' || !$hasSecret || !str_starts_with($effectiveRedirect, 'https://'))) {
            $errors[] = 'Single sign-on can be enabled only with an issuer, a client id, a client secret and an https redirect URI.';
        }

        if (!$errors) {
            try {
                if ($secret !== '') {
                    save_secret_setting('sso_oidc_client_secret', $secret);
                } elseif (!empty($_POST['clear_secret'])) {
                    save_secret_setting('sso_oidc_client_secret', '');
                }
                foreach ([
                    'sso_oidc_issuer' => $issuer, 'sso_oidc_client_id' => $clientId, 'sso_oidc_redirect_uri' => $redirect,
                    'sso_oidc_label' => $in('label'), 'sso_oidc_scopes' => $in('scopes'),
                    'sso_oidc_allowed_domains' => implode(', ', sso_oidc_parse_domains($in('allowed_domains'))),
                    'sso_oidc_role_claim' => $in('role_claim'), 'sso_oidc_role_map' => trim($roleMapRaw),
                    'sso_oidc_default_role' => $defaultRole, 'sso_oidc_auto_provision' => $on('auto_provision'),
                    'sso_oidc_link_by_email' => $on('link_by_email'), 'sso_oidc_role_sync' => $on('role_sync'),
                    'sso_oidc_local_login' => $on('local_login'), 'sso_oidc_mfa_mode' => $mfaMode,
                    'sso_oidc_allow_internal' => $on('allow_internal'), 'sso_oidc_clock_skew' => (string)$skew,
                    'sso_oidc_enabled' => $on('enabled'),
                ] as $name => $value) {
                    save_setting($name, $value);
                }
                header('Location: /sso_settings.php?saved=1');
                exit;
            } catch (Throwable $e) {
                error_log('OPNMGR: single sign-on settings not saved: ' . $e->getMessage());
                $errors[] = 'The settings could not be saved: ' . ($e instanceof OpnmgrCryptoUnavailable
                    ? 'the master key needed to encrypt the client secret is not available.' : 'database error.');
            }
        }
    }
}
if (($_GET['saved'] ?? '') === '1') {
    $notice = ['oidc' => 'Single sign-on', 'ldap' => 'Directory sign-in', 'saml' => 'SAML sign-in'][$tab] . ' settings saved.';
} elseif (($_GET['saved'] ?? '') === 'unlinked') {
    $notice = 'The account was unlinked from its single sign-on identity.';
}

if ($tab === 'oidc') {
    $linked = db()->query('SELECT id, username, email, role, is_active, oidc_issuer, oidc_linked_at FROM users
                            WHERE oidc_link_key IS NOT NULL ORDER BY username')->fetchAll(PDO::FETCH_ASSOC);
} else {
    $s = db()->prepare('SELECT u.id, u.username, u.email, u.role, u.is_active, i.provider AS oidc_issuer, i.linked_at AS oidc_linked_at
                          FROM sso_identities i JOIN users u ON u.id = i.user_id WHERE i.method = ? ORDER BY u.username');
    $s->execute([$tab]);
    $linked = $s->fetchAll(PDO::FETCH_ASSOC);
}
$ldapCfg = sso_ldap_config();
$samlCfg = sso_saml_config();
$storedRedirect = (string)(db()->query("SELECT `value` FROM settings WHERE `name` = 'sso_oidc_redirect_uri'")->fetchColumn() ?: '');
$roleMapText = '';
foreach ($cfg['role_map'] as $g => $r) {
    $roleMapText .= "{$g} = {$r}\n";
}
$h = fn($v): string => htmlspecialchars((string)$v);
$checked = fn(bool $b): string => $b ? ' checked' : '';

require_once __DIR__ . '/inc/header.php';
?>
<div class="container">
    <div class="page-header"><h1>Single sign-on</h1>
        <p class="page-description">Sign in with OpenID Connect, a directory (LDAP / Active Directory) or SAML 2.0. Each is off until you enable it; administrators always keep local password sign-in.</p></div>
    <nav class="subnav" aria-label="Sign-in methods"><ul class="nav nav-tabs">
        <?php foreach ($tabs as $tk => $tl): ?>
            <li class="nav-item"><a class="nav-link<?php echo $tk === $tab ? ' active' : ''; ?>" href="/sso_settings.php?tab=<?php echo $tk; ?>"<?php echo $tk === $tab ? ' aria-current="page"' : ''; ?>><?php echo $h($tl); ?></a></li>
        <?php endforeach; ?>
    </ul></nav>

    <?php if ($notice): ?>
        <div class="alert alert-success" role="status" id="sso-notice"><?php echo $h($notice); ?></div>
    <?php endif; ?>
    <?php foreach ($errors as $e): ?>
        <div class="alert alert-danger" role="alert"><?php echo htmlspecialchars((string)$e); ?></div>
    <?php endforeach; ?>
    <?php if ($test !== null): ?>
        <div class="alert alert-<?php echo $test['ok'] ? 'success' : 'danger'; ?>" role="status" id="sso-test-result"><?php echo $h($test['text']); ?></div>
    <?php endif; ?>

    <?php if ($tab === 'ldap'): ?>
        <?php sso_settings_render_ldap($ldapCfg, $h, $checked); ?>
    <?php elseif ($tab === 'saml'): ?>
        <?php sso_settings_render_saml($samlCfg, $h, $checked); ?>
    <?php else: ?>
    <form method="post" autocomplete="off">
        <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
        <input type="hidden" name="action" value="save">
        <div class="row g-3">
            <div class="col-lg-6">
                <div class="card h-100">
                    <div class="card-header"><h2 class="h5 mb-0">Identity provider</h2></div>
                    <div class="card-body">
                        <div class="form-check form-switch mb-3">
                            <input class="form-check-input" type="checkbox" role="switch" name="enabled" value="1" id="sso-enabled"<?php echo $checked($cfg['enabled']); ?>>
                            <label class="form-check-label" for="sso-enabled">Enable single sign-on</label>
                        </div>
                        <div class="mb-3">
                            <label for="sso-issuer" class="form-label">Issuer URL</label>
                            <input type="url" class="form-control" id="sso-issuer" name="issuer" maxlength="255" value="<?php echo $h($cfg['issuer']); ?>" placeholder="https://idp.example.com/realms/staff">
                            <small class="text-muted">Discovery is read from the issuer's /.well-known/openid-configuration; its issuer must match exactly.</small>
                        </div>
                        <div class="mb-3">
                            <label for="sso-client-id" class="form-label">Client id</label>
                            <input type="text" class="form-control" id="sso-client-id" name="client_id" maxlength="255" value="<?php echo $h($cfg['client_id']); ?>">
                        </div>
                        <div class="mb-3">
                            <label for="sso-client-secret" class="form-label">Client secret</label>
                            <input type="password" class="form-control" id="sso-client-secret" name="client_secret" maxlength="1024" autocomplete="new-password"
                                   placeholder="<?php echo $cfg['client_secret'] !== '' ? 'Stored (encrypted). Leave empty to keep it.' : 'Not set'; ?>">
                            <?php if ($cfg['client_secret'] !== ''): ?>
                                <div class="form-check mt-2">
                                    <input class="form-check-input" type="checkbox" name="clear_secret" value="1" id="sso-clear-secret">
                                    <label class="form-check-label" for="sso-clear-secret">Remove the stored secret</label>
                                </div>
                            <?php endif; ?>
                        </div>
                        <div class="mb-3">
                            <label for="sso-redirect" class="form-label">Redirect URI</label>
                            <input type="url" class="form-control" id="sso-redirect" name="redirect_uri" maxlength="255" value="<?php echo $h($storedRedirect); ?>"
                                   placeholder="<?php echo $h($cfg['redirect_uri'] !== '' ? $cfg['redirect_uri'] : 'https://manager.example.com/sso_callback.php'); ?>">
                            <small class="text-muted">Register this exact URI at the provider. Empty uses <code><?php echo $h($cfg['redirect_uri'] !== '' ? $cfg['redirect_uri'] : '(server URL not set)'); ?></code>.</small>
                        </div>
                        <div class="row g-2">
                            <div class="col-sm-6 mb-3">
                                <label for="sso-label" class="form-label">Button label</label>
                                <input type="text" class="form-control" id="sso-label" name="label" maxlength="64" value="<?php echo $h($cfg['label']); ?>">
                            </div>
                            <div class="col-sm-6 mb-3">
                                <label for="sso-scopes" class="form-label">Scopes</label>
                                <input type="text" class="form-control" id="sso-scopes" name="scopes" maxlength="255" value="<?php echo $h($cfg['scopes']); ?>">
                            </div>
                        </div>
                        <div class="row g-2">
                            <div class="col-sm-6 mb-3">
                                <label for="sso-skew" class="form-label">Clock skew allowed (seconds)</label>
                                <input type="number" class="form-control" id="sso-skew" name="clock_skew" min="0" max="<?php echo SSO_OIDC_MAX_SKEW; ?>" value="<?php echo (int)$cfg['clock_skew']; ?>">
                            </div>
                            <div class="col-sm-6 mb-3 d-flex align-items-end">
                                <div class="form-check">
                                    <input class="form-check-input" type="checkbox" name="allow_internal" value="1" id="sso-internal"<?php echo $checked($cfg['allow_internal']); ?>>
                                    <label class="form-check-label" for="sso-internal">Provider is on a private network</label>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="col-lg-6">
                <div class="card h-100">
                    <div class="card-header"><h2 class="h5 mb-0">Accounts and access</h2></div>
                    <div class="card-body">
                        <div class="form-check mb-2">
                            <input class="form-check-input" type="checkbox" name="local_login" value="1" id="sso-local"<?php echo $checked($cfg['local_login']); ?>>
                            <label class="form-check-label" for="sso-local">Local password sign-in still allowed for everyone</label>
                        </div>
                        <p class="small text-muted">When cleared, only administrators can sign in with a password (the break-glass path, always kept).</p>
                        <div class="form-check mb-2">
                            <input class="form-check-input" type="checkbox" name="link_by_email" value="1" id="sso-link-email"<?php echo $checked($cfg['link_by_email']); ?>>
                            <label class="form-check-label" for="sso-link-email">Link an existing account by verified e-mail address</label>
                        </div>
                        <div class="form-check mb-2">
                            <input class="form-check-input" type="checkbox" name="auto_provision" value="1" id="sso-provision"<?php echo $checked($cfg['auto_provision']); ?>>
                            <label class="form-check-label" for="sso-provision">Create accounts automatically (auto-provision)</label>
                        </div>
                        <div class="form-check mb-3">
                            <input class="form-check-input" type="checkbox" name="role_sync" value="1" id="sso-role-sync"<?php echo $checked($cfg['role_sync']); ?>>
                            <label class="form-check-label" for="sso-role-sync">Update the role from the group mapping at every sign-in</label>
                        </div>
                        <div class="mb-3">
                            <label for="sso-domains" class="form-label">Allowed e-mail domains</label>
                            <input type="text" class="form-control" id="sso-domains" name="allowed_domains" value="<?php echo $h(implode(', ', $cfg['allowed_domains'])); ?>" placeholder="example.com, example.org">
                            <small class="text-muted">When set, every single sign-on needs a verified e-mail address in one of these domains.</small>
                        </div>
                        <div class="row g-2">
                            <div class="col-sm-6 mb-3">
                                <label for="sso-role-claim" class="form-label">Group claim</label>
                                <input type="text" class="form-control" id="sso-role-claim" name="role_claim" maxlength="64" value="<?php echo $h($cfg['role_claim']); ?>">
                            </div>
                            <div class="col-sm-6 mb-3">
                                <label for="sso-default-role" class="form-label">Role when no group maps</label>
                                <select class="form-select" id="sso-default-role" name="default_role">
                                    <option value="">None: do not create the account</option>
                                    <?php foreach (OPNMGR_ROLES_FOR_SSO as $r): ?>
                                        <option value="<?php echo $h($r); ?>"<?php echo $cfg['default_role'] === $r ? ' selected' : ''; ?>><?php echo $h($r); ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                        </div>
                        <div class="mb-3">
                            <label for="sso-role-map" class="form-label">Group to role mapping</label>
                            <textarea class="form-control font-monospace" id="sso-role-map" name="role_map" rows="4" placeholder="opnmgr-admins = admin&#10;noc = technician"><?php echo $h($roleMapText); ?></textarea>
                            <small class="text-muted">One "group = role" per line; the most privileged match wins.</small>
                        </div>
                        <div class="mb-0">
                            <label for="sso-mfa" class="form-label">Second factor</label>
                            <select class="form-select" id="sso-mfa" name="mfa_mode">
                                <option value="local_totp"<?php echo $cfg['mfa_mode'] === 'local_totp' ? ' selected' : ''; ?>>Still require local two-factor (default)</option>
                                <option value="idp_amr"<?php echo $cfg['mfa_mode'] === 'idp_amr' ? ' selected' : ''; ?>>Accept the provider's multi-factor sign-in (amr contains mfa)</option>
                            </select>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        <div class="d-flex gap-2 mt-3">
            <button type="submit" class="btn btn-primary"><i class="fas fa-save me-2" aria-hidden="true"></i>Save</button>
        </div>
    </form>

    <form method="post" class="mt-2">
        <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
        <input type="hidden" name="action" value="test">
        <button type="submit" class="btn btn-outline-secondary"><i class="fas fa-plug me-2" aria-hidden="true"></i>Test the saved provider</button>
    </form>
    <?php endif; ?>

    <div class="card mt-4">
        <div class="card-header"><h2 class="h5 mb-0">Linked accounts</h2></div>
        <div class="card-body">
            <?php if (!$linked): ?>
                <p class="text-muted mb-0">No account is linked to a <?php echo $h($tabs[$tab]); ?> identity.</p>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-sm align-middle mb-0">
                        <thead><tr><th scope="col">User</th><th scope="col">E-mail</th><th scope="col">Role</th><th scope="col"><?php echo $tab === 'ldap' ? 'Directory' : 'Provider'; ?></th><th scope="col">Linked</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
                        <tbody>
                        <?php foreach ($linked as $u): ?>
                            <tr>
                                <td><?php echo $h($u['username']); ?><?php echo (int)$u['is_active'] === 0 ? ' <span class="status-badge tone-neutral">deactivated</span>' : ''; ?></td>
                                <td><?php echo $h($u['email'] ?? ''); ?></td>
                                <td><?php echo $h($u['role']); ?></td>
                                <td><code><?php echo $h($u['oidc_issuer']); ?></code></td>
                                <td><?php echo $h($u['oidc_linked_at']); ?></td>
                                <td class="text-end">
                                    <form method="post" class="d-inline">
                                        <input type="hidden" name="csrf" value="<?php echo $h(csrf_token()); ?>">
                                        <input type="hidden" name="action" value="<?php echo $tab === 'oidc' ? 'unlink' : 'identity_unlink'; ?>">
                                        <input type="hidden" name="method" value="<?php echo $h($tab); ?>">
                                        <input type="hidden" name="user_id" value="<?php echo (int)$u['id']; ?>">
                                        <button type="submit" class="btn btn-sm btn-outline-danger" aria-label="Unlink <?php echo $h($u['username']); ?>">Unlink</button>
                                    </form>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<?php require_once __DIR__ . '/inc/footer.php'; ?>
