<?php
/**
 * Policy rendering for new users on OpenVPN and IPsec remote-access servers that were made by hand on the firewall
 * (VPN Manager, 3.127.0; the VPN client setup wizard). The WireGuard counterpart is render_wg_add.php.
 *
 * ipsec_eap_user_add   ONE EAP secret (OPNsense/IPsec/preSharedKeys/preSharedKey, keyType EAP, ident = user name) for
 *                      a Swanctl connection whose clients sign in with EAP-MSCHAPv2. EAP secrets are global on the
 *                      firewall: the user can sign in to every EAP-MSCHAPv2 connection on it, as with a user added in
 *                      the firewall's own pre-shared key page.
 * openvpn_user_add     for an OpenVPN instance (OPNsense/OpenVPN/Instances, role server, remote access):
 *                      a client certificate signed by the instance's CA when it requires one (root <cert>, without
 *                      the private key: that is in the profile only), and a local user (system/user, no privileges,
 *                      no shell) when it signs users in against the Local Database.
 *
 * Secrets (the EAP password, the user's password hash) are not in the revision: they are read, encrypted, from
 * vpn_hand_made_secrets at plan time. The planner refuses a server that is gone, changed how it authenticates since the
 * user was made (fingerprint), or a user name taken in the meantime. Nothing else is written: not the server, its
 * rules, other users or keys.
 */

const POLICY_VPN_USER_RE = '/^[A-Za-z0-9][A-Za-z0-9._@-]{0,31}$/';

if (!function_exists('policy_hmu_ipsec_servers')) {
    /** Child elements of a Swanctl list whose <connection> is $uuid. */
    function policy_hmu_swanctl_for(DOMElement $root, string $list, string $tag, string $uuid): array
    {
        $box = policy_dom_path($root, 'OPNsense/Swanctl/' . $list);
        return array_values(array_filter($box ? policy_dom_children($box, $tag) : [],
            fn($n) => policy_dom_text($n, 'connection') === $uuid && policy_dom_text($n, 'enabled') !== '0'));
    }

    /** A CA's certificate (PEM) by refid, or ''. With $withKey, its private key too: ['crt' => PEM, 'prv' => PEM|''] */
    function policy_hmu_ca(DOMElement $root, string $refid): array
    {
        foreach (policy_dom_children($root, 'ca') as $c) {
            if ($refid !== '' && policy_dom_text($c, 'refid') === $refid) {
                $crt = base64_decode((string)policy_dom_text($c, 'crt'), true);
                $prv = base64_decode((string)policy_dom_text($c, 'prv'), true);
                return ['crt' => is_string($crt) ? $crt : '', 'prv' => is_string($prv) ? $prv : '', 'name' => (string)policy_dom_text($c, 'descr')];
            }
        }
        return ['crt' => '', 'prv' => '', 'name' => ''];
    }

    /** The CA (refid) that signed a certificate given by refid, or ''. */
    function policy_hmu_cert_caref(DOMElement $root, string $refid): string
    {
        foreach (policy_dom_children($root, 'cert') as $c) {
            if ($refid !== '' && policy_dom_text($c, 'refid') === $refid) {
                return (string)policy_dom_text($c, 'caref');
            }
        }
        return '';
    }

    /**
     * IPsec remote-access servers made by hand (Swanctl connections that accept any remote address) and whether users
     * can be added: only EAP-MSCHAPv2 sign-in. Each: ref, name, ok, reason, local_id, ca_pem, fingerprint.
     * Site-to-site connections are not returned. Legacy (phase 1) mobile setups are returned as not supported.
     */
    function policy_hmu_ipsec_servers(DOMElement $root): array
    {
        $out = [];
        $box = policy_dom_path($root, 'OPNsense/Swanctl/Connections');
        foreach ($box ? policy_dom_children($box, 'Connection') : [] as $c) {
            $uuid = $c->getAttribute('uuid');
            if ($uuid === '' || policy_wg_is_owned($uuid, [])) {
                continue;
            }
            $remote = trim((string)policy_dom_text($c, 'remote_addrs'));
            $mobile = $remote === '' || $remote === '%any' || str_contains($remote, '/') || trim((string)policy_dom_text($c, 'pools')) !== '';
            if (!$mobile) {
                continue;   // site-to-site
            }
            $name = (string)policy_dom_text($c, 'description') ?: 'IPsec ' . substr($uuid, 0, 8);
            $remotes = policy_hmu_swanctl_for($root, 'remotes', 'remote', $uuid);
            $locals = policy_hmu_swanctl_for($root, 'locals', 'local', $uuid);
            $auths = array_map(fn($n) => (string)policy_dom_text($n, 'auth'), $remotes);
            $local = $locals[0] ?? null;
            $certRef = $local ? trim(explode(',', (string)policy_dom_text($local, 'certs'))[0]) : '';
            $ca = policy_hmu_ca($root, policy_hmu_cert_caref($root, $certRef));
            $s = ['ref' => $uuid, 'name' => $name, 'ok' => false, 'reason' => '', 'local_id' => $local ? (string)policy_dom_text($local, 'id') : '',
                  'ca_pem' => $ca['crt'], 'enabled' => policy_dom_text($c, 'enabled') === '1',
                  'fingerprint' => hash('sha256', $uuid . '|' . implode(',', $auths))];
            if (!$s['enabled']) {
                $s['reason'] = 'Disabled on the firewall.';
            } elseif (in_array('eap-mschapv2', $auths, true)) {
                $s['ok'] = true;
            } elseif (array_filter($auths, fn($a) => str_starts_with($a, 'eap-radius'))) {
                $s['reason'] = 'Its users sign in through RADIUS: add them in the RADIUS server.';
            } elseif ($auths) {
                $s['reason'] = 'Its clients sign in with ' . implode(', ', array_unique($auths)) . ', not with a user name and password; add them on the firewall.';
            } else {
                $s['reason'] = 'It has no remote authentication in the backup.';
            }
            $out[] = $s;
        }
        foreach (policy_dom_children(policy_dom_child($root, 'ipsec') ?? $root, 'phase1') as $p1) {
            if (policy_dom_child($p1, 'mobile') !== null) {
                $out[] = ['ref' => 'ikeid:' . policy_dom_text($p1, 'ikeid'), 'name' => (string)policy_dom_text($p1, 'descr') ?: 'IPsec (legacy) mobile',
                          'ok' => false, 'reason' => 'A legacy (phase 1) mobile setup: OPNManager adds users to Swanctl connections only.',
                          'local_id' => '', 'ca_pem' => '', 'enabled' => policy_dom_child($p1, 'disabled') === null, 'fingerprint' => ''];
            }
        }
        return $out;
    }

    /**
     * OpenVPN remote-access instances made by hand (role server, no remote networks) and what a new user needs.
     * Each: ref, name, ok, reason, needs_cert, local_user, ca_ref, ca_pem, ca_key (private: only for signing, never
     * returned to a page), proto, port, dev, auth, ciphers, tls_mode, tls_key (secret), remote_cert_tls, fingerprint.
     */
    function policy_hmu_openvpn_servers(DOMElement $root): array
    {
        $out = [];
        $box = policy_dom_path($root, 'OPNsense/OpenVPN/Instances');
        foreach ($box ? policy_dom_children($box, 'Instance') : [] as $n) {
            $uuid = $n->getAttribute('uuid');
            if ($uuid === '' || policy_wg_is_owned($uuid, []) || policy_dom_text($n, 'role') !== 'server') {
                continue;
            }
            if (trim((string)policy_dom_text($n, 'route')) !== '' || str_starts_with((string)policy_dom_text($n, 'topology'), 'p2p')) {
                continue;   // site-to-site
            }
            $t = fn(string $f) => trim((string)policy_dom_text($n, $f));
            $authmode = array_values(array_filter(array_map('trim', explode(',', $t('authmode')))));
            $verify = $t('verify_client_cert') ?: 'require';
            $needsCert = $t('ca') !== '' && ($verify === 'require' || ($verify === 'optional' && !$authmode));
            $ca = policy_hmu_ca($root, $t('ca'));
            $tls = ['mode' => '', 'key' => ''];
            if ($t('tls_key') !== '') {
                foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/OpenVPN/StaticKeys') ?? $root, 'StaticKey') as $k) {
                    if ($k->getAttribute('uuid') === $t('tls_key')) {
                        $tls = ['mode' => (string)policy_dom_text($k, 'mode'), 'key' => (string)policy_dom_text($k, 'key')];
                    }
                }
            }
            $s = ['ref' => $uuid, 'vpnid' => $t('vpnid'), 'name' => $t('description') ?: 'OpenVPN server ' . $t('vpnid'), 'ok' => false, 'reason' => '',
                  'needs_cert' => $needsCert, 'local_user' => in_array('Local Database', $authmode, true), 'auth_servers' => $authmode,
                  'ca_ref' => $t('ca'), 'ca_pem' => $ca['crt'], 'ca_key' => $ca['prv'], 'proto' => strtolower($t('proto') ?: 'udp'),
                  'port' => $t('port') ?: '1194', 'dev' => $t('dev_type') ?: 'tun', 'auth' => $t('auth'), 'ciphers' => $t('data-ciphers'),
                  'tls_mode' => $tls['mode'], 'tls_key' => $tls['key'], 'remote_cert_tls' => $t('remote_cert_tls') === '1',
                  'enabled' => $t('enabled') === '1',
                  'fingerprint' => hash('sha256', implode('|', [$uuid, $t('ca'), $verify, implode(',', $authmode), $t('local_group'), $t('tls_key')]))];
            if (!$s['enabled']) {
                $s['reason'] = 'Disabled on the firewall.';
            } elseif ($t('local_group') !== '') {
                $s['reason'] = "It only accepts members of the group '{$t('local_group')}'; add the user on the firewall.";
            } elseif ($authmode && !$s['local_user']) {
                $s['reason'] = 'Its users sign in through ' . implode(', ', $authmode) . ': add them there.';
            } elseif ($needsCert && ($ca['crt'] === '' || $ca['prv'] === '')) {
                $s['reason'] = 'Its certificate authority has no private key on the firewall, so OPNManager cannot sign a client certificate.';
            } elseif (!$needsCert && !$s['local_user']) {
                $s['reason'] = 'It neither requires a client certificate nor signs users in, so there is nothing to add.';
            } elseif ($t('tls_key') !== '' && $tls['key'] === '') {
                $s['reason'] = 'Its TLS key is not in the backup, so a working profile cannot be made.';
            } else {
                $s['ok'] = true;
            }
            $out[] = $s;
        }
        foreach (policy_dom_children(policy_dom_child($root, 'openvpn') ?? $root, 'openvpn-server') as $l) {
            $out[] = ['ref' => 'openvpn-server:' . policy_dom_text($l, 'vpnid'), 'vpnid' => (string)policy_dom_text($l, 'vpnid'), 'name' => (string)policy_dom_text($l, 'description') ?: 'OpenVPN (legacy) server',
                      'ok' => false, 'reason' => 'A legacy OpenVPN server: OPNManager adds users to OpenVPN instances only.', 'needs_cert' => false,
                      'local_user' => false, 'enabled' => policy_dom_child($l, 'disable') === null, 'fingerprint' => ''];
        }
        return $out;
    }

    function policy_hmu_find(array $list, string $ref): ?array
    {
        foreach ($list as $s) {
            if ($s['ref'] === $ref) { return $s; }
        }
        return null;
    }

    /** Whether a user name is taken: an EAP/PSK identity (IPsec) or a system user (OpenVPN). */
    function policy_hmu_user_taken(DOMElement $root, string $kind, string $name, string $skipUuid = ''): bool
    {
        if ($kind === 'ipsec') {
            foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/IPsec/preSharedKeys') ?? $root, 'preSharedKey') as $n) {
                if ($n->getAttribute('uuid') !== $skipUuid && strcasecmp((string)policy_dom_text($n, 'ident'), $name) === 0) { return true; }
            }
            return false;
        }
        foreach (policy_dom_children(policy_dom_child($root, 'system') ?? $root, 'user') as $n) {
            if ($n->getAttribute('uuid') !== $skipUuid && strcasecmp((string)policy_dom_text($n, 'name'), $name) === 0) { return true; }
        }
        return false;
    }

    /** Read and check one secret of vpn_hand_made_secrets; null when missing or changed. */
    function policy_hmu_secret(int $id, string $sha, int $firewallId, string $ref): ?string
    {
        if (!function_exists('opnmgr_decrypt')) { require_once __DIR__ . '/../crypto.php'; }
        $q = db()->prepare('SELECT secret_enc FROM vpn_hand_made_secrets WHERE id = ? AND firewall_id = ? AND tunnel_ref = ?');
        $q->execute([$id, $firewallId, $ref]);
        $enc = $q->fetchColumn();
        if ($enc === false || !hash_equals($sha, hash('sha256', (string)$enc))) {
            return null;
        }
        $v = opnmgr_decrypt((string)$enc);
        return is_string($v) && $v !== '' ? $v : null;
    }

    /** Concrete objects for ipsec_eap_user_add and openvpn_user_add components. */
    function policy_hmu_objects(array $c, array $s, array $ctx, array &$errors, string $where): array
    {
        if ((int)($s['firewall_id'] ?? 0) !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this user was made for another firewall and cannot be deployed here";
            return [];
        }
        $uuidRe = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';
        $type = (string)$c['type'];
        $name = (string)($s['username'] ?? '');
        if (!preg_match(POLICY_VPN_USER_RE, $name)) {
            $errors[] = "{$where}: '{$name}' is not a valid user name";
            return [];
        }
        $ref = (string)($s['server_ref'] ?? '');
        if (!preg_match($uuidRe, $ref) || !preg_match('/^[0-9a-f]{64}$/', (string)($s['fingerprint'] ?? ''))) {
            $errors[] = "{$where}: the server reference or its fingerprint is invalid";
            return [];
        }
        $fid = (int)$ctx['firewall_id'];
        $o = ['kind' => $type === 'ipsec_eap_user_add' ? 'ipsec_user_add' : 'ovpn_user_add', 'key' => (string)$c['key'], 'origin' => (string)$c['key'],
              'server_ref' => $ref, 'fingerprint' => (string)$s['fingerprint'], 'username' => $name];
        if ($type === 'ipsec_eap_user_add') {
            $entry = (string)($s['entry_uuid'] ?? '');
            $pw = policy_hmu_secret((int)($s['secret_id'] ?? 0), (string)($s['secret_sha256'] ?? ''), $fid, 'eap:' . $entry);
            if (!preg_match($uuidRe, $entry) || $pw === null) {
                $errors[] = "{$where}: the user's password is missing or was changed; add the user again";
                return [];
            }
            return [$o + ['entry_uuid' => $entry, 'password' => $pw]];
        }
        $user = (string)($s['user_uuid'] ?? '');
        $cert = (string)($s['cert_uuid'] ?? '');
        if (($user !== '' && !preg_match($uuidRe, $user)) || ($cert !== '' && !preg_match($uuidRe, $cert)) || ($user === '' && $cert === '')) {
            $errors[] = "{$where}: the user or certificate reference is invalid";
            return [];
        }
        $hash = null;
        if ($user !== '') {
            $hash = policy_hmu_secret((int)($s['secret_id'] ?? 0), (string)($s['secret_sha256'] ?? ''), $fid, 'ovpn-user:' . $user);
            if ($hash === null || !str_starts_with($hash, '$2y$')) {
                $errors[] = "{$where}: the user's password is missing or was changed; add the user again";
                return [];
            }
        }
        $crt = (string)($s['cert_pem'] ?? '');
        if ($cert !== '' && (@openssl_x509_parse($crt) === false || !preg_match('/^[0-9a-f]{13}$/', (string)($s['cert_refid'] ?? '')))) {
            $errors[] = "{$where}: the client certificate is unreadable";
            return [];
        }
        return [$o + ['user_uuid' => $user, 'uid' => (int)($s['uid'] ?? 0), 'password_hash' => $hash, 'cert_uuid' => $cert,
                      'cert_refid' => (string)($s['cert_refid'] ?? ''), 'cert_pem' => $crt, 'ca_ref' => (string)($s['ca_ref'] ?? '')]];
    }

    /** Add the users; refuse or block as the header describes. */
    function policy_plan_hmu(DOMDocument $doc, DOMElement $root, array $objects, array &$plan): void
    {
        $users = array_values(array_filter($objects, fn($o) => in_array($o['kind'], ['ipsec_user_add', 'ovpn_user_add'], true)));
        if (!$users) {
            return;
        }
        foreach ($users as $o) {
            $ipsec = $o['kind'] === 'ipsec_user_add';
            $srv = policy_hmu_find($ipsec ? policy_hmu_ipsec_servers($root) : policy_hmu_openvpn_servers($root), $o['server_ref']);
            if ($srv === null) {
                $plan['errors'][] = "The VPN server {$o['server_ref']} is not in this firewall's configuration (it was removed or the backup is older); nothing was changed";
                continue;
            }
            if (!hash_equals($srv['fingerprint'], $o['fingerprint'])) {
                $plan['errors'][] = "How '{$srv['name']}' signs users in changed on the firewall after the user was made; add the user again";
                continue;
            }
            $plan['managed'][] = ['kind' => $o['kind'], 'key' => $o['key']];
            if ($ipsec) {
                if (policy_hmu_user_taken($root, 'ipsec', $o['username'], $o['entry_uuid'])) {
                    $plan['blockers'][] = "A key or EAP secret for '{$o['username']}' already exists on this firewall; choose another user name";
                }
                $ips = policy_dom_path($root, 'OPNsense/IPsec');
                if ($ips === null) {
                    $plan['errors'][] = 'This configuration has no IPsec section';
                    continue;
                }
                $node = policy_ovpn_upsert_item($doc, policy_dom_ensure($ips, 'preSharedKeys'), 'preSharedKey', $o['entry_uuid'], [
                    'ident' => $o['username'], 'remote_ident' => '', 'keyType' => 'EAP', 'Key' => $o['password'],
                    'description' => 'OPNManager: user ' . $o['username'] . ' (' . $srv['name'] . ')',
                ], 'ipsec_eap_user', $o['key'], $o['username'], ['user' => $o['username'], 'server' => $srv['name']], $plan);
                $last = count($plan['changes']) - 1;
                unset($plan['changes'][$last]['fields']['Key']);
                continue;
            }
            if ($o['cert_uuid'] !== '') {
                if ($srv['ca_ref'] !== $o['ca_ref']) {
                    $plan['errors'][] = "The certificate authority of '{$srv['name']}' changed after the user was made; add the user again";
                    continue;
                }
                policy_ovpn_upsert_root($doc, $root, 'cert', $o['cert_uuid'], [
                    'refid' => $o['cert_refid'], 'descr' => 'OPNManager VPN user ' . $o['username'] . ' (' . $srv['name'] . ')', 'caref' => $o['ca_ref'],
                    'crt' => base64_encode($o['cert_pem']), 'csr' => '', 'prv' => '',
                ], 'ovpn_user_cert', $o['key'] . '__cert', 'Client certificate ' . $o['username'], $plan);
            }
            if ($o['user_uuid'] !== '') {
                $sys = policy_dom_child($root, 'system');
                if ($sys === null) {
                    $plan['errors'][] = 'This configuration has no system section';
                    continue;
                }
                if (policy_hmu_user_taken($root, 'openvpn', $o['username'], $o['user_uuid'])) {
                    $plan['blockers'][] = "A user named '{$o['username']}' already exists on this firewall; choose another user name";
                }
                foreach (policy_dom_children($sys, 'user') as $u) {
                    if ($u->getAttribute('uuid') !== $o['user_uuid'] && (int)policy_dom_text($u, 'uid') === $o['uid']) {
                        $plan['blockers'][] = "The user id {$o['uid']} is taken on this firewall by '" . policy_dom_text($u, 'name') . "'; add the user again";
                    }
                }
                // The firewall's own user fields, in its order; everything not set here is empty (no privileges, no shell).
                $template = null;
                foreach (policy_dom_children($sys, 'user') as $u) { $template ??= $u; if (policy_dom_text($u, 'scope') === 'user') { $template = $u; break; } }
                $names = $template ? array_map(fn($c) => $c->nodeName, policy_dom_children($template)) : [];
                $names = $names ?: ['uid', 'name', 'disabled', 'scope', 'expires', 'authorizedkeys', 'otp_seed', 'shell', 'password', 'descr'];
                $set = ['uid' => (string)$o['uid'], 'name' => $o['username'], 'disabled' => '0', 'scope' => 'user', 'password' => $o['password_hash'],
                        'descr' => 'OPNManager VPN user (' . $srv['name'] . ')'];
                $fields = [];
                foreach (array_unique(array_merge($names, array_keys($set))) as $f) { $fields[$f] = $set[$f] ?? ''; }
                $existing = null;
                foreach (policy_dom_children($sys, 'user') as $u) { if ($u->getAttribute('uuid') === $o['user_uuid']) { $existing = $u; } }
                if ($existing !== null) {
                    $diff = policy_apply_fields($existing, array_intersect_key($fields, $set));
                    unset($diff['password']);
                    $plan['managed'][] = ['kind' => 'ovpn_user_account', 'key' => $o['key'] . '__user'];
                    $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => 'ovpn_user_account', 'key' => $o['key'] . '__user',
                                          'identity' => $o['username'], 'fields' => $diff, 'object' => ['user' => $o['username']]];
                } else {
                    $users = policy_dom_children($sys, 'user');
                    $ref = null;
                    if ($users) {
                        for ($x = end($users)->nextSibling; $x !== null; $x = $x->nextSibling) { if ($x instanceof DOMElement) { $ref = $x; break; } }
                    }
                    [$indent, $unit] = policy_dom_child_indent($sys);
                    policy_dom_insert($sys, policy_dom_build($doc, 'user', $fields, ['uuid' => $o['user_uuid']], $indent, $unit), $ref);
                    $plan['managed'][] = ['kind' => 'ovpn_user_account', 'key' => $o['key'] . '__user'];
                    $plan['changes'][] = ['op' => 'create', 'kind' => 'ovpn_user_account', 'key' => $o['key'] . '__user', 'identity' => $o['username'],
                                          'fields' => [], 'object' => ['user' => $o['username'], 'privileges' => 'none', 'shell' => 'none']];
                }
            }
        }
        $plan['blockers'] = array_values(array_unique($plan['blockers']));
    }
}
