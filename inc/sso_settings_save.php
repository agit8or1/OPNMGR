<?php
/**
 * Saving the LDAP and SAML tabs of sso_settings.php (security.sso_saml_ldap, docs/SSO.md). The page checks
 * settings.manage and the CSRF token before calling these; every value goes through save_setting (audited), the LDAP
 * bind password through save_secret_setting (encrypted, never sent back to the browser).
 */

require_once __DIR__ . '/sso_ldap.php';
require_once __DIR__ . '/sso_saml.php';

if (!function_exists('sso_settings_common_errors')) {
    /**
     * Checks shared by both tabs: role mapping lines, default role, label length.
     *
     * @param array<string, mixed> $post
     * @return list<string>
     */
    function sso_settings_common_errors(array $post): array
    {
        $errors = [];
        $bad = sso_role_map_bad_lines((string)($post['role_map'] ?? ''));
        if ($bad) {
            $errors[] = 'Role mapping lines must read "group = role" with a role of admin, technician or readonly: '
                . implode('; ', array_slice($bad, 0, 3));
        }
        $role = trim((string)($post['default_role'] ?? ''));
        if ($role !== '' && !in_array($role, OPNMGR_ROLES_FOR_SSO, true)) {
            $errors[] = 'Unknown default role.';
        }
        if (mb_strlen(trim((string)($post['label'] ?? ''))) > 64) {
            $errors[] = 'The label is too long.';
        }
        return $errors;
    }

    /**
     * The account settings both tabs share, as setting name => value.
     *
     * @param array<string, mixed> $post
     * @return array<string, string>
     */
    function sso_settings_common_values(string $m, array $post): array
    {
        $on = fn(string $k): string => !empty($post[$k]) ? '1' : '0';
        return [
            "sso_{$m}_label" => trim((string)($post['label'] ?? '')),
            "sso_{$m}_role_map" => trim(str_replace("\r\n", "\n", (string)($post['role_map'] ?? ''))),
            "sso_{$m}_default_role" => trim((string)($post['default_role'] ?? '')),
            "sso_{$m}_auto_provision" => $on('auto_provision'), "sso_{$m}_link_by_email" => $on('link_by_email'),
            "sso_{$m}_role_sync" => $on('role_sync'), "sso_{$m}_local_login" => $on('local_login'),
        ];
    }

    /**
     * Save the LDAP tab. Returns the errors; nothing is saved when there are any.
     *
     * @param array<string, mixed> $post
     * @return list<string>
     */
    function sso_settings_save_ldap(array $post): array
    {
        $in = fn(string $k): string => trim((string)($post[$k] ?? ''));
        $on = fn(string $k): string => !empty($post[$k]) ? '1' : '0';
        $errors = sso_settings_common_errors($post);
        $current = sso_ldap_config();
        $password = (string)($post['bind_password'] ?? '');
        if (strlen($password) > 1024 || strlen($in('bind_dn')) > 512 || strlen($in('base_dn')) > 512 || strlen($in('user_filter')) > 512) {
            $errors[] = 'A value is too long.';
        }
        foreach (['id_attr', 'email_attr', 'group_attr'] as $k) {
            if ($in($k) !== '' && !preg_match('/^[A-Za-z][A-Za-z0-9-]{0,63}$/', $in($k))) {
                $errors[] = 'Attribute names are letters, digits and hyphens.';
                break;
            }
        }
        $timeout = $in('timeout') === '' ? SSO_LDAP_DEFAULT_TIMEOUT : (int)$in('timeout');
        if ($timeout < 1 || $timeout > 30) {
            $errors[] = 'The timeout must be between 1 and 30 seconds.';
        }
        // The configuration as it would be after saving, checked with the same rule sign-in uses.
        $next = array_merge($current, [
            'uri' => $in('uri'), 'starttls' => !empty($post['starttls']), 'allow_plain' => !empty($post['allow_plain']),
            'ca_file' => $in('ca_file'), 'bind_dn' => $in('bind_dn'), 'base_dn' => $in('base_dn'),
            'user_filter' => $in('user_filter') !== '' ? $in('user_filter') : SSO_LDAP_DEFAULT_FILTER,
            'bind_password' => $password !== '' ? $password : (empty($post['clear_bind_password']) ? $current['bind_password'] : ''),
        ]);
        $configError = $in('uri') === '' && $in('base_dn') === '' ? 'no server' : sso_ldap_config_error($next);
        if (!empty($post['enabled']) && $configError !== '') {
            $errors[] = 'Directory sign-in can be enabled only with a usable configuration: ' . $configError . '.';
        } elseif ($in('uri') !== '' && $configError !== '') {
            $errors[] = ucfirst($configError) . '.';
        }
        if ($errors) {
            return $errors;
        }
        if ($password !== '') {
            save_secret_setting('sso_ldap_bind_password', $password);
        } elseif (!empty($post['clear_bind_password'])) {
            save_secret_setting('sso_ldap_bind_password', '');
        }
        $values = sso_settings_common_values('ldap', $post) + [
            'sso_ldap_uri' => $in('uri'), 'sso_ldap_starttls' => $on('starttls'), 'sso_ldap_allow_plain' => $on('allow_plain'),
            'sso_ldap_ca_file' => $in('ca_file'), 'sso_ldap_bind_dn' => $in('bind_dn'), 'sso_ldap_base_dn' => $in('base_dn'),
            'sso_ldap_user_filter' => $in('user_filter'), 'sso_ldap_id_attr' => $in('id_attr'), 'sso_ldap_email_attr' => $in('email_attr'),
            'sso_ldap_group_attr' => $in('group_attr'), 'sso_ldap_timeout' => (string)$timeout, 'sso_ldap_enabled' => $on('enabled'),
        ];
        foreach ($values as $name => $value) {
            save_setting($name, $value);
        }
        return [];
    }

    /**
     * Save the SAML tab. IdP metadata, when pasted, fills the entity ID, sign-in URL and certificate.
     *
     * @param array<string, mixed> $post
     * @return list<string>
     */
    function sso_settings_save_saml(array $post): array
    {
        $in = fn(string $k): string => trim((string)($post[$k] ?? ''));
        $on = fn(string $k): string => !empty($post[$k]) ? '1' : '0';
        $errors = sso_settings_common_errors($post);
        $entity = $in('idp_entity_id');
        $ssoUrl = $in('idp_sso_url');
        $cert = trim(str_replace("\r\n", "\n", (string)($post['idp_cert'] ?? '')));
        if ($in('idp_metadata') !== '') {
            $md = sso_saml_parse_idp_metadata((string)$post['idp_metadata']);
            if (!$md['ok']) {
                return array_merge($errors, ['IdP metadata: ' . $md['error'] . '.']);
            }
            [$entity, $ssoUrl, $cert] = [$md['entity_id'], $md['sso_url'], implode('', $md['certs'])];
        }
        $base = rtrim($in('base_url'), '/');
        if ($base !== '' && !preg_match('~^https://[^/?#\s]+(/[^?#\s]*)?$~', $base)) {
            $errors[] = 'The base URL must be an https URL without a query.';
        }
        if (strlen($entity) > 255 || strlen($in('sp_entity_id')) > 255 || strlen($ssoUrl) > 1024 || strlen($cert) > 65536) {
            $errors[] = 'A value is too long.';
        }
        foreach (sso_saml_parse_certs($cert) as $pem) {
            $e = sso_saml_cert_error($pem);
            if ($e !== '') {
                $errors[] = 'IdP certificate: ' . $e . '.';
            }
        }
        if ($cert !== '' && !sso_saml_parse_certs($cert)) {
            $errors[] = 'The IdP certificate is not PEM or base64.';
        }
        $values = sso_settings_common_values('saml', $post) + [
            'sso_saml_idp_entity_id' => $entity, 'sso_saml_idp_sso_url' => $ssoUrl, 'sso_saml_idp_cert' => $cert,
            'sso_saml_base_url' => $base, 'sso_saml_sp_entity_id' => $in('sp_entity_id'),
            'sso_saml_want_messages_signed' => $on('want_messages_signed'),
            'sso_saml_nameid_format' => in_array($in('nameid_format'), SSO_SAML_NAMEID_FORMATS, true) ? $in('nameid_format') : SSO_SAML_NAMEID_FORMATS[0],
            'sso_saml_email_attr' => $in('email_attr'), 'sso_saml_group_attr' => $in('group_attr'), 'sso_saml_username_attr' => $in('username_attr'),
            'sso_saml_mfa_mode' => $in('mfa_mode') === 'idp_authn_context' ? 'idp_authn_context' : 'local_totp',
            'sso_saml_mfa_contexts' => trim(str_replace("\r\n", "\n", (string)($post['mfa_contexts'] ?? ''))),
            'sso_saml_enabled' => $on('enabled'),
        ];
        if (!$errors && !empty($post['enabled'])) {
            // Checked as it would be after saving (base URL, certificates, library).
            $next = array_merge(sso_saml_config(), ['idp_entity_id' => $entity, 'idp_sso_url' => $ssoUrl, 'idp_certs' => sso_saml_parse_certs($cert)]);
            if ($base !== '') {
                $next['base_url'] = $base;
                $next['acs_url'] = $base . '/saml_acs.php';
            }
            $bad = sso_saml_config_error($next);
            if ($bad !== '') {
                $errors[] = 'SAML sign-in can be enabled only with a usable configuration: ' . $bad . '.';
            }
        }
        if ($errors) {
            return $errors;
        }
        foreach ($values as $name => $value) {
            save_setting($name, $value);
        }
        return [];
    }
}
