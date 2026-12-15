<?php
/**
 * Policy rendering for firewall certificates issued and renewed by the OPNsense ACME client plugin
 * (os-acme-client), roadmap cert.firewall_acme.
 *
 * Design: OPNManager does not speak ACME itself. It configures the plugin that already runs on the firewall, through
 * the policy pipeline (plan against the newest backup, approval, apply with a pre-change backup, the on-device recovery
 * timer, read-back verification). Why:
 *   - the private key is created on the firewall and never leaves it; the manager never holds a firewall's key;
 *   - HTTP-01 has to be answered by the firewall itself (the name points at it), and DNS-01 tokens are used where
 *     the certificate is issued;
 *   - renewal keeps working when the manager is down or the firewall cannot reach it, and the plugin installs the
 *     renewed certificate in the firewall's trust store and runs its restart actions;
 *   - nothing is installed on the firewall: when the plugin is not there, the plan says so and changes nothing.
 * Firewall certificates are not connectivity: nothing here touches the agent, tunnels, the web GUI's certificate
 * choice (system/webgui/ssl-certref) or any rule. The web GUI uses an issued certificate only once someone selects it
 * on the firewall; renewals then replace it in place.
 *
 * An acme_certificate component (one per firewall, written only by inc/cert/firewall_acme.php) renders, under
 * OPNsense/AcmeClient (os-acme-client 4.x model, as found in the sanitized 26.7 fixture):
 *   accounts/account          the ACME account (Let's Encrypt production or staging; one account uuid per environment,
 *                             so switching environment never reuses an account key registered with the other CA)
 *   validations/validation    HTTP-01 (the plugin's own challenge listener) or DNS-01 with a provider's credentials
 *   actions/action            optional: restart the web GUI after issue and renewal
 *   certificates/certificate  the names (the first is the common name, the rest altNames), key type, renew interval
 *   settings                  enabled, autoRenewal and UpdateCron (the renewal job)
 *   OPNsense/cron/jobs/job    the daily renewal job ("acmeclient cron-auto-renew"), unless the plugin already has one
 * Every object has a deterministic uuid (policy_uuid) and an [opnmgr:...] marker in its description. Objects made by
 * hand in the plugin are never changed. State the plugin writes (the account key, certRefId, status fields) is created
 * empty and never touched afterwards.
 *
 * DNS provider credentials are not in the component: it names a row of firewall_acme_secrets (encrypted) and the
 * SHA-256 of its ciphertext, read and decrypted here at plan time. They reach the rendered configuration (the
 * artifact, which is never stored) and nothing else: diffs show them as "(hidden)".
 *
 * The field names of the validation providers and of the action type follow the plugin's model as documented; they
 * have not been checked against a live device (roadmap: validation none).
 */

if (!function_exists('policy_acme_providers')) {
    /**
     * DNS-01 providers offered: id => [label, acme.sh service, fields [name => [plugin field, label, required]]].
     * Every field is a credential: stored encrypted, masked in every plan, never shown again.
     */
    function policy_acme_providers(): array
    {
        return [
            'cloudflare' => ['label' => 'Cloudflare', 'service' => 'dns_cf', 'fields' => [
                'token'      => ['dns_cf_token', 'API token', true],
                'account_id' => ['dns_cf_account_id', 'Account ID', false],
                'zone_id'    => ['dns_cf_zone_id', 'Zone ID', false],
            ]],
            'route53' => ['label' => 'Amazon Route 53', 'service' => 'dns_aws', 'fields' => [
                'access_key_id' => ['dns_aws_id', 'Access key ID', true],
                'secret'        => ['dns_aws_secret', 'Secret access key', true],
            ]],
            'hetzner' => ['label' => 'Hetzner DNS', 'service' => 'dns_hetzner', 'fields' => [
                'token' => ['dns_hetzner_token', 'API token', true],
            ]],
            'digitalocean' => ['label' => 'DigitalOcean', 'service' => 'dns_dgon', 'fields' => [
                'token' => ['dns_dgon_key', 'API token', true],
            ]],
        ];
    }

    /** Every plugin field that holds a provider credential (for clearing and masking). */
    function policy_acme_credential_fields(): array
    {
        $out = [];
        foreach (policy_acme_providers() as $p) {
            foreach ($p['fields'] as [$f]) { $out[$f] = true; }
        }
        return array_keys($out);
    }

    function policy_acme_key_types(): array
    {
        return ['ec256' => ['key_ec256', 'ECDSA P-256'], 'ec384' => ['key_ec384', 'ECDSA P-384'],
                'rsa2048' => ['key_2048', 'RSA 2048'], 'rsa4096' => ['key_4096', 'RSA 4096']];
    }

    /** Names that never get a publicly trusted certificate. */
    function policy_acme_private_suffixes(): array
    {
        return ['local', 'localhost', 'localdomain', 'lan', 'home', 'internal', 'intranet', 'corp', 'private', 'test', 'invalid', 'home.arpa', 'arpa', 'onion'];
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Domain names (IDNA)
    // -----------------------------------------------------------------------------------------------------------------

    /** RFC 3492 Punycode of one lower-case label; null when it cannot be encoded. */
    function policy_acme_punycode(string $label): ?string
    {
        $cps = [];
        foreach (preg_split('//u', $label, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $ch) { $cps[] = mb_ord($ch, 'UTF-8'); }
        if (!$cps) { return null; }
        $base = 36; $tmin = 1; $tmax = 26; $skew = 38; $damp = 700; $n = 128; $delta = 0; $bias = 72;
        $out = '';
        foreach ($cps as $c) { if ($c < 0x80) { $out .= chr($c); } }
        $b = strlen($out);
        $h = $b;
        if ($b > 0) { $out .= '-'; }
        $digit = fn(int $d) => chr($d < 26 ? $d + 97 : $d + 22);
        $adapt = function (int $delta, int $num, bool $first) use ($base, $tmin, $tmax, $skew, $damp): int {
            $delta = $first ? intdiv($delta, $damp) : intdiv($delta, 2);
            $delta += intdiv($delta, $num);
            $k = 0;
            while ($delta > intdiv(($base - $tmin) * $tmax, 2)) { $delta = intdiv($delta, $base - $tmin); $k += $base; }
            return $k + intdiv(($base - $tmin + 1) * $delta, $delta + $skew);
        };
        $total = count($cps);
        while ($h < $total) {
            $m = PHP_INT_MAX;
            foreach ($cps as $c) { if ($c >= $n && $c < $m) { $m = $c; } }
            $delta += ($m - $n) * ($h + 1);
            $n = $m;
            foreach ($cps as $c) {
                if ($c < $n) { $delta++; }
                if ($c === $n) {
                    $q = $delta;
                    for ($k = $base; ; $k += $base) {
                        $t = $k <= $bias ? $tmin : ($k >= $bias + $tmax ? $tmax : $k - $bias);
                        if ($q < $t) { break; }
                        $out .= $digit($t + ($q - $t) % ($base - $t));
                        $q = intdiv($q - $t, $base - $t);
                    }
                    $out .= $digit($q);
                    $bias = $adapt($delta, $h + 1, $h === $b);
                    $delta = 0;
                    $h++;
                }
            }
            $delta++;
            $n++;
        }
        return $out;
    }

    /**
     * One name as ASCII (A-labels), or an error. With the intl extension the full IDNA2008/UTS #46 check is used;
     * without it, labels are lower-cased, limited to letters, marks, digits and hyphens, and Punycode-encoded.
     * @return array{ok:bool, ascii:string, error:string, wildcard:bool}
     */
    function policy_acme_domain(string $raw): array
    {
        $bad = fn(string $e) => ['ok' => false, 'ascii' => '', 'error' => "'{$raw}' {$e}", 'wildcard' => false];
        $d = trim($raw);
        if ($d === '' || strlen($d) > 300 || preg_match('/[\x00-\x20\x7f\/\\\\:@?#]/', $d)) {
            return $bad('is not a domain name');
        }
        if (!mb_check_encoding($d, 'UTF-8')) {
            return $bad('is not valid UTF-8');
        }
        $wild = str_starts_with($d, '*.');
        $body = $wild ? substr($d, 2) : $d;
        if (str_contains($body, '*')) {
            return $bad('has a wildcard that is not the whole first label (only *.name is possible)');
        }
        if (str_ends_with($body, '.')) {
            return $bad('ends with a dot');
        }
        if (filter_var($body, FILTER_VALIDATE_IP) || preg_match('/^[0-9.]+$/', $body) || str_starts_with($body, '[')) {
            return $bad('is an IP address; ACME certificates here are for names only');
        }
        if (function_exists('idn_to_ascii')) {
            $info = [];
            $a = idn_to_ascii($body, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ | IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46, $info);
            if ($a === false || !empty($info['errors'])) {
                // Same reasons as the path without intl, so an operator sees why a name is refused on every host.
                $e = (int)($info['errors'] ?? 0);
                $flag = fn(string $c) => defined($c) && ($e & (int)constant($c)) !== 0;
                if ($flag('IDNA_ERROR_EMPTY_LABEL')) { return $bad('has an empty label'); }
                if ($flag('IDNA_ERROR_LABEL_TOO_LONG') || $flag('IDNA_ERROR_LEADING_HYPHEN') || $flag('IDNA_ERROR_TRAILING_HYPHEN')) {
                    return $bad('has a label that is empty, longer than 63 characters, or starts or ends with a hyphen');
                }
                if ($flag('IDNA_ERROR_HYPHEN_3_4')) {
                    return $bad('has a label with "--" in the third and fourth position that is not an IDNA label');
                }
                if ($flag('IDNA_ERROR_DOMAIN_NAME_TOO_LONG')) { return $bad('is longer than 253 characters'); }
                if ($flag('IDNA_ERROR_DISALLOWED') || $flag('IDNA_ERROR_LEADING_COMBINING_MARK') || $flag('IDNA_ERROR_INVALID_ACE_LABEL')
                    || $flag('IDNA_ERROR_BIDI') || $flag('IDNA_ERROR_CONTEXTJ') || $flag('IDNA_ERROR_PUNYCODE')) {
                    return $bad('contains characters a domain name cannot have');
                }
                return $bad('is not a valid internationalized domain name');
            }
            $labels = explode('.', strtolower($a));
        } else {
            $labels = [];
            foreach (explode('.', mb_strtolower($body, 'UTF-8')) as $l) {
                if ($l === '' ) { return $bad('has an empty label'); }
                if (preg_match('/^[a-z0-9-]+$/', $l)) { $labels[] = $l; continue; }
                if (!preg_match('/^[\p{L}\p{M}\p{N}-]+$/u', $l) || preg_match('/^\p{M}/u', $l)) {
                    return $bad('contains characters a domain name cannot have');
                }
                if (class_exists('Normalizer') && !Normalizer::isNormalized($l, Normalizer::FORM_C)) {
                    return $bad('is not in Unicode normal form C');
                }
                $p = policy_acme_punycode($l);
                if ($p === null) { return $bad('cannot be encoded'); }
                $labels[] = 'xn--' . $p;
            }
        }
        if (count($labels) < 2) {
            return $bad('needs at least two labels (name.tld)');
        }
        foreach ($labels as $l) {
            if ($l === '' || strlen($l) > 63 || !preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/', $l)) {
                return $bad('has a label that is empty, longer than 63 characters, or starts or ends with a hyphen');
            }
            if (substr($l, 2, 2) === '--' && !str_starts_with($l, 'xn--')) {
                return $bad('has a label with "--" in the third and fourth position that is not an IDNA label');
            }
        }
        $tld = end($labels);
        if (ctype_digit($tld)) {
            return $bad('has a numeric top-level label');
        }
        $ascii = implode('.', $labels);
        if (strlen($ascii) > 253) {
            return $bad('is longer than 253 characters');
        }
        foreach (policy_acme_private_suffixes() as $sfx) {
            if ($ascii === $sfx || str_ends_with($ascii, '.' . $sfx)) {
                return $bad("ends in .{$sfx}, which a public certificate authority does not issue for");
            }
        }
        return ['ok' => true, 'ascii' => ($wild ? '*.' : '') . $ascii, 'error' => '', 'wildcard' => $wild];
    }

    /**
     * A list of names for one certificate.
     * @return array{ok:bool, errors:string[], domains:string[]}
     */
    function policy_acme_domains(array $raw, string $method): array
    {
        $errors = [];
        $out = [];
        $raw = array_values(array_filter(array_map(fn($v) => trim((string)$v), $raw), fn($v) => $v !== ''));
        if (!$raw) {
            $errors[] = 'Give at least one domain name';
        }
        if (count($raw) > 50) {
            $errors[] = 'At most 50 names per certificate';
        }
        foreach ($raw as $r) {
            $d = policy_acme_domain($r);
            if (!$d['ok']) { $errors[] = $d['error']; continue; }
            if ($d['wildcard'] && $method !== 'dns01') {
                $errors[] = "'{$r}' is a wildcard; wildcard names can only be validated with DNS-01, not HTTP-01";
                continue;
            }
            if (in_array($d['ascii'], $out, true)) {
                $errors[] = "'{$r}' is listed twice";
                continue;
            }
            $out[] = $d['ascii'];
        }
        return ['ok' => !$errors, 'errors' => $errors, 'domains' => $out];
    }

    /** Whether an ACME account e-mail address is acceptable. */
    function policy_acme_email_ok(string $e): bool
    {
        return strlen($e) <= 254 && filter_var($e, FILTER_VALIDATE_EMAIL) !== false && !preg_match('/[\s<>"\']/', $e);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Plugin presence
    // -----------------------------------------------------------------------------------------------------------------

    /**
     * Whether os-acme-client is installed and has written its configuration, from a stored configuration.
     * OPNsense lists installed plugins in system/firmware/plugins; the plugin's model lives in OPNsense/AcmeClient.
     * @return array{installed:bool, configured:bool, ready:bool, version:string, reason:string}
     */
    function policy_acme_plugin_state(?DOMElement $root): array
    {
        $out = ['installed' => false, 'configured' => false, 'ready' => false, 'version' => '', 'reason' => ''];
        if ($root === null || $root->nodeName !== 'opnsense') {
            $out['reason'] = 'Firewall certificates through ACME are available on OPNsense only. pfSense is not supported: its ACME package keeps a different configuration, and OPNManager does not configure it.';
            return $out;
        }
        $plugins = array_map('trim', explode(',', (string)(policy_dom_path($root, 'system/firmware') ? policy_dom_text(policy_dom_path($root, 'system/firmware'), 'plugins') : '')));
        $out['installed'] = in_array('os-acme-client', $plugins, true);
        $sec = policy_dom_path($root, 'OPNsense/AcmeClient');
        $out['configured'] = $sec !== null;
        $out['version'] = $sec ? substr($sec->getAttribute('version'), 0, 16) : '';
        if (!$out['installed'] && !$out['configured']) {
            $out['reason'] = 'The os-acme-client plugin is not installed on this firewall. Install it on the firewall (System > Firmware > Plugins) and take a new backup; OPNManager does not install packages.';
        } elseif (!$out['installed']) {
            $out['reason'] = 'The firewall\'s configuration has an ACME client section, but os-acme-client is not listed as an installed plugin (it may have been removed). Install it again on the firewall and take a new backup; OPNManager does not install packages.';
        } elseif (!$out['configured']) {
            $out['reason'] = 'os-acme-client is installed but has not written its configuration yet. Open Services > ACME Client > Settings on the firewall once, save, and take a new backup.';
        } else {
            $out['ready'] = true;
        }
        return $out;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // Objects and planning
    // -----------------------------------------------------------------------------------------------------------------

    /** Concrete objects for an acme_certificate component: only on the firewall it was made for. */
    function policy_acme_objects(array $c, array $s, array $ctx, array &$errors, string $where): array
    {
        if ((int)($s['firewall_id'] ?? 0) !== (int)($ctx['firewall_id'] ?? -1)) {
            $errors[] = "{$where}: this certificate configuration was made for another firewall and cannot be deployed here";
            return [];
        }
        $key = (string)$c['key'];
        if (!empty($s['removed'])) {
            return [['kind' => 'acme', 'key' => $key, 'origin' => $key, 'removed' => true]];
        }
        $creds = [];
        $sid = (int)($s['secret_id'] ?? 0);
        $method = (string)($s['validation'] ?? '');
        $provider = (string)($s['dns_provider'] ?? '');
        if ($method === 'dns01') {
            $providers = policy_acme_providers();
            if (!isset($providers[$provider])) {
                $errors[] = "{$where}: '{$provider}' is not a supported DNS provider";
                return [];
            }
            if ($sid <= 0) {
                $errors[] = "{$where}: the DNS provider credentials are missing; save the configuration again";
                return [];
            }
            if (!function_exists('opnmgr_decrypt')) { require_once __DIR__ . '/../crypto.php'; }
            $q = db()->prepare('SELECT secret_enc FROM firewall_acme_secrets WHERE id = ? AND firewall_id = ? AND provider = ?');
            $q->execute([$sid, (int)$ctx['firewall_id'], $provider]);
            $enc = $q->fetchColumn();
            if ($enc === false || !hash_equals((string)($s['secret_sha256'] ?? ''), hash('sha256', (string)$enc))) {
                $errors[] = "{$where}: the stored DNS provider credentials are missing or were changed; save the configuration again";
                return [];
            }
            $plain = opnmgr_decrypt((string)$enc);
            $creds = is_string($plain) ? json_decode($plain, true) : null;
            if (!is_array($creds)) {
                $errors[] = "{$where}: the stored DNS provider credentials cannot be read";
                return [];
            }
        } elseif ($method !== 'http01') {
            $errors[] = "{$where}: unknown validation method";
            return [];
        }
        $o = policy_acme_object($key, $s, $creds);
        foreach (policy_acme_check($o) as $e) { $errors[] = "{$where}: {$e}"; }
        if ($errors) {
            return [];
        }
        return [$o, ['kind' => 'acme_cron', 'key' => $key . '__renew', 'origin' => $key,
                     'minute' => (string)(((int)$ctx['firewall_id'] * 11 + 17) % 60), 'hour' => (string)(2 + (int)$ctx['firewall_id'] % 4)]];
    }

    /** The object both the planner and the page's preview work with. $creds: provider field id => value. */
    function policy_acme_object(string $key, array $s, array $creds): array
    {
        return ['kind' => 'acme', 'key' => $key, 'origin' => $key, 'removed' => false,
                'environment' => (string)($s['environment'] ?? 'production') === 'staging' ? 'staging' : 'production',
                'email' => trim((string)($s['email'] ?? '')), 'domains' => array_values(array_map('strval', (array)($s['domains'] ?? []))),
                'validation' => (string)($s['validation'] ?? ''), 'dns_provider' => (string)($s['dns_provider'] ?? ''),
                'dns_sleep' => (int)($s['dns_sleep'] ?? 0), 'key_type' => (string)($s['key_type'] ?? 'ec256'),
                'renew_days' => (int)($s['renew_days'] ?? 60), 'restart_gui' => !empty($s['restart_gui']), 'creds' => $creds];
    }

    /** @return string[] */
    function policy_acme_check(array $o, bool $checkDomains = true): array
    {
        $e = [];
        if (!policy_acme_email_ok($o['email'])) {
            $e[] = 'The account e-mail address is not valid';
        }
        if (!in_array($o['validation'], ['http01', 'dns01'], true)) {
            $e[] = 'Choose HTTP-01 or DNS-01 validation';
        }
        $d = $checkDomains ? policy_acme_domains($o['domains'], $o['validation']) : ['ok' => false, 'errors' => [], 'domains' => []];
        $e = array_merge($e, $d['errors']);
        if ($d['ok'] && $d['domains'] !== $o['domains']) {
            $e[] = 'The names are not in their checked form; save the configuration again';
        }
        if (!isset(policy_acme_key_types()[$o['key_type']])) {
            $e[] = 'Unknown key type';
        }
        if ($o['renew_days'] < 1 || $o['renew_days'] > 80) {
            $e[] = 'Renew after 1 to 80 days (Let\'s Encrypt certificates are valid for 90 days at most)';
        }
        if ($o['dns_sleep'] < 0 || $o['dns_sleep'] > 3600) {
            $e[] = 'DNS propagation wait: 0 to 3600 seconds';
        }
        if ($o['validation'] === 'dns01') {
            $p = policy_acme_providers()[$o['dns_provider']] ?? null;
            if ($p === null) {
                $e[] = 'Choose a DNS provider';
            } else {
                foreach ($p['fields'] as $id => [, $label, $req]) {
                    $v = (string)($o['creds'][$id] ?? '');
                    if ($req && $v === '') { $e[] = "{$p['label']}: {$label} is required"; }
                    if (strlen($v) > 512 || preg_match('/[\x00-\x1f\x7f]/', $v)) { $e[] = "{$p['label']}: {$label} is not acceptable"; }
                }
            }
        }
        return $e;
    }

    /** Mask credential fields of a diff, so no credential reaches a plan, a page or a log. */
    function policy_acme_mask(array $diff): array
    {
        foreach (policy_acme_credential_fields() as $f) {
            if (isset($diff[$f])) {
                $diff[$f] = [($diff[$f][0] ?? '') === '' ? '(empty)' : '(hidden)', ($diff[$f][1] ?? '') === '' ? '(cleared)' : '(new value)'];
            }
        }
        return $diff;
    }

    /** The node of a list with this uuid, or null. */
    function policy_acme_find(?DOMElement $parent, string $tag, string $uuid): ?DOMElement
    {
        foreach ($parent ? policy_dom_children($parent, $tag) : [] as $n) {
            if ($n->getAttribute('uuid') === $uuid) { return $n; }
        }
        return null;
    }

    /**
     * Create or update one managed node; $state fields are written only when the node is created (plugin state).
     */
    function policy_acme_put(DOMDocument $doc, DOMElement $parent, string $tag, string $uuid, array $fields, array $state, array &$plan,
                             string $kind, string $key, string $identity, array $summary, bool $mask = false): void
    {
        $n = policy_acme_find($parent, $tag, $uuid);
        if ($n !== null) {
            $diff = policy_apply_fields($n, $fields);
            $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => $kind, 'key' => $key, 'identity' => $identity,
                                  'fields' => $mask ? policy_acme_mask($diff) : $diff, 'object' => $summary];
            return;
        }
        [$indent, $unit] = policy_dom_child_indent($parent);
        policy_dom_insert($parent, policy_dom_build($doc, $tag, ['id' => ''] + $fields + $state, ['uuid' => $uuid], $indent, $unit));
        $plan['changes'][] = ['op' => 'create', 'kind' => $kind, 'key' => $key, 'identity' => $identity, 'fields' => [], 'object' => $summary];
    }

    /** Remove one managed node when present. */
    function policy_acme_drop(?DOMElement $parent, string $tag, string $uuid, array &$plan, string $kind, string $key, string $identity): void
    {
        $n = policy_acme_find($parent, $tag, $uuid);
        if ($n !== null) {
            policy_dom_remove($n);
            $plan['changes'][] = ['op' => 'delete', 'kind' => $kind, 'key' => $key, 'identity' => $identity, 'fields' => [], 'object' => []];
        }
    }

    /** The uuids of one component's objects. */
    function policy_acme_uuids(int $tpl, string $key): array
    {
        return ['account_production' => policy_uuid($tpl, $key . '__account_prod'), 'account_staging' => policy_uuid($tpl, $key . '__account_stg'),
                'validation' => policy_uuid($tpl, $key . '__validation'), 'action' => policy_uuid($tpl, $key . '__restart_gui'),
                'certificate' => policy_uuid($tpl, $key . '__certificate'), 'cron' => policy_uuid($tpl, $key . '__renew')];
    }

    /** Plan the plugin configuration of every acme object (one per firewall in practice). */
    function policy_plan_acme(DOMDocument $doc, DOMElement $root, int $tpl, array $objects, array &$plan, array $ctx): void
    {
        $acme = array_values(array_filter($objects, fn($o) => $o['kind'] === 'acme'));
        if (!$acme) {
            return;
        }
        $state = policy_acme_plugin_state($root);
        if (!$state['ready']) {
            $plan['blockers'][] = 'ACME: ' . $state['reason'];
            return;
        }
        $sec = policy_dom_path($root, 'OPNsense/AcmeClient');
        foreach ($acme as $o) {
            $u = policy_acme_uuids($tpl, $o['key']);
            $box = fn(string $name) => policy_dom_child($sec, $name) ?? policy_dom_ensure($sec, $name);
            $settings = policy_dom_child($sec, 'settings') ?? policy_dom_ensure($sec, 'settings');
            $cronBox = policy_dom_path($root, 'OPNsense/cron/jobs');
            $updateCron = (string)policy_dom_text($settings, 'UpdateCron');
            if ($o['removed']) {
                foreach (['account_production' => 'account', 'account_staging' => 'account'] as $k => $tag) {
                    policy_acme_drop(policy_dom_child($sec, 'accounts'), 'account', $u[$k], $plan, 'acme_account', $o['key'], 'ACME account (' . ($k === 'account_staging' ? 'staging' : 'production') . ')');
                }
                policy_acme_drop(policy_dom_child($sec, 'validations'), 'validation', $u['validation'], $plan, 'acme_validation', $o['key'], 'ACME validation');
                policy_acme_drop(policy_dom_child($sec, 'actions'), 'action', $u['action'], $plan, 'acme_action', $o['key'], 'ACME action: restart the web GUI');
                policy_acme_drop(policy_dom_child($sec, 'certificates'), 'certificate', $u['certificate'], $plan, 'acme_certificate', $o['key'], 'ACME certificate');
                if ($updateCron === $u['cron']) {
                    $plan['changes'][] = ['op' => 'modify', 'kind' => 'acme_settings', 'key' => $o['key'], 'identity' => 'ACME client settings',
                                          'fields' => policy_apply_fields($settings, ['UpdateCron' => '']), 'object' => []];
                }
                $plan['managed'][] = ['kind' => 'acme', 'key' => $o['key'], 'value' => 'removed'];
                $plan['warnings'][] = 'ACME: certificates already issued stay in System > Trust > Certificates and keep working until they expire; they are no longer renewed by OPNManager\'s configuration.';
                continue;
            }
            $env = $o['environment'];
            $primary = $o['domains'][0];
            $marker = fn(string $text, string $suffix) => policy_with_marker($text, $tpl, $o['key'] . $suffix);
            $summaryAcct = ['ca' => $env === 'staging' ? "Let's Encrypt (staging)" : "Let's Encrypt", 'email' => $o['email']];
            $acctKey = $env === 'staging' ? 'account_staging' : 'account_production';
            $other = $env === 'staging' ? 'account_production' : 'account_staging';
            policy_acme_put($doc, $box('accounts'), 'account', $u[$acctKey],
                ['enabled' => '1', 'name' => 'OPNManager ' . ($env === 'staging' ? 'staging' : 'production'), 'description' => $marker('OPNManager ACME account', '__account'),
                 'email' => $o['email'], 'ca' => $env === 'staging' ? 'letsencrypt_test' : 'letsencrypt'],
                ['custom_ca' => '', 'eab_kid' => '', 'eab_hmac' => '', 'key' => '', 'statusCode' => '', 'statusLastUpdate' => ''],
                $plan, 'acme_account', $o['key'], 'ACME account: ' . $summaryAcct['ca'], $summaryAcct);
            policy_acme_drop(policy_dom_child($sec, 'accounts'), 'account', $u[$other], $plan, 'acme_account', $o['key'], 'ACME account (' . ($other === 'account_staging' ? 'staging' : 'production') . ')');

            // Validation: the plugin's own HTTP-01 listener, or DNS-01 with one provider. Credentials of other providers are
            // cleared so no stale secret stays behind after a provider change.
            $vf = ['enabled' => '1', 'name' => 'OPNManager ' . ($o['validation'] === 'dns01' ? 'DNS-01' : 'HTTP-01'),
                   'description' => $marker('OPNManager ACME validation', '__validation'), 'method' => $o['validation']];
            $summaryVal = ['method' => $o['validation'] === 'dns01' ? 'DNS-01' : 'HTTP-01'];
            if ($o['validation'] === 'http01') {
                $vf += ['http_service' => 'opnsense', 'http_opn_autodiscovery' => '1', 'dns_service' => ''];
            } else {
                $p = policy_acme_providers()[$o['dns_provider']];
                $vf += ['dns_service' => $p['service'], 'dns_sleep' => (string)$o['dns_sleep']];
                $summaryVal['provider'] = $p['label'];
            }
            $valBox = $box('validations');
            $existing = policy_acme_find($valBox, 'validation', $u['validation']);
            $own = $o['validation'] === 'dns01' ? array_column(policy_acme_providers()[$o['dns_provider']]['fields'], 0) : [];
            foreach (policy_acme_providers() as $pid => $p) {
                foreach ($p['fields'] as $id => [$field]) {
                    if (in_array($field, $own, true)) {
                        $vf[$field] = $pid === $o['dns_provider'] ? (string)($o['creds'][$id] ?? '') : '';
                    } elseif ($existing !== null && (string)policy_dom_text($existing, $field) !== '') {
                        $vf[$field] = '';
                    }
                }
            }
            policy_acme_put($doc, $valBox, 'validation', $u['validation'], $vf, [], $plan, 'acme_validation', $o['key'], 'ACME validation: ' . $summaryVal['method'], $summaryVal, true);

            $actBox = $box('actions');
            if ($o['restart_gui']) {
                policy_acme_put($doc, $actBox, 'action', $u['action'], ['enabled' => '1', 'name' => 'OPNManager restart web GUI',
                    'description' => $marker('Restart the web GUI after issue and renewal', '__restart_gui'), 'type' => 'restart_gui'], [],
                    $plan, 'acme_action', $o['key'], 'ACME action: restart the web GUI', ['type' => 'restart_gui']);
            } else {
                policy_acme_drop($actBox, 'action', $u['action'], $plan, 'acme_action', $o['key'], 'ACME action: restart the web GUI');
            }

            $kt = policy_acme_key_types()[$o['key_type']];
            $summaryCert = ['names' => $o['domains'], 'key' => $kt[1], 'renew_after_days' => $o['renew_days'], 'restart_gui' => $o['restart_gui']];
            policy_acme_put($doc, $box('certificates'), 'certificate', $u['certificate'],
                ['enabled' => '1', 'name' => $primary, 'description' => $marker('OPNManager ACME certificate', '__certificate'),
                 'altNames' => implode(',', array_slice($o['domains'], 1)), 'account' => $u[$acctKey], 'validationMethod' => $u['validation'],
                 'keyLength' => $kt[0], 'ocsp' => '0', 'restartActions' => $o['restart_gui'] ? $u['action'] : '', 'autoRenewal' => '1',
                 'renewInterval' => (string)$o['renew_days'], 'aliasmode' => 'none', 'domainalias' => '', 'challengealias' => ''],
                ['certRefId' => '', 'lastUpdate' => '', 'statusCode' => '', 'statusLastUpdate' => ''],
                $plan, 'acme_certificate', $o['key'], 'ACME certificate: ' . $primary, $summaryCert);

            // Renewal: the plugin's own job when it already has one, otherwise a managed daily job.
            $theirs = $updateCron !== '' && $updateCron !== $u['cron'] && policy_acme_find($cronBox, 'job', $updateCron) !== null;
            $cron = array_values(array_filter($objects, fn($x) => $x['kind'] === 'acme_cron' && $x['origin'] === $o['key']))[0] ?? null;
            if (!$theirs && $cron !== null) {
                $jobs = policy_dom_ensure($root, 'OPNsense/cron/jobs');
                $schedule = sprintf('daily at %02d:%02d', (int)$cron['hour'], (int)$cron['minute']);
                policy_acme_put($doc, $jobs, 'job', $u['cron'], ['origin' => 'AcmeClient', 'enabled' => '1', 'minutes' => $cron['minute'], 'hours' => $cron['hour'],
                    'days' => '*', 'months' => '*', 'weekdays' => '*', 'who' => 'root', 'command' => 'acmeclient cron-auto-renew', 'parameters' => '',
                    'description' => policy_with_marker('Renew ACME certificates', $tpl, $cron['key'])], [],
                    $plan, 'cron', $cron['key'], 'Cron: renew ACME certificates', ['schedule' => $schedule, 'command' => 'acmeclient cron-auto-renew']);
                $plan['managed'][] = ['kind' => 'cron', 'key' => $cron['key'], 'value' => $schedule];
            }
            $sf = ['enabled' => '1', 'autoRenewal' => '1'] + ($theirs ? [] : ['UpdateCron' => $u['cron']]);
            $diff = policy_apply_fields($settings, $sf);
            $plan['changes'][] = ['op' => $diff ? 'modify' : 'unchanged', 'kind' => 'acme_settings', 'key' => $o['key'], 'identity' => 'ACME client settings',
                                  'fields' => $diff, 'object' => ['enabled' => true, 'auto_renewal' => true]];
            $plan['managed'][] = ['kind' => 'acme', 'key' => $o['key'], 'value' => implode(',', $o['domains'])];

            // Hand-made certificates for the same names would be renewed twice.
            foreach (policy_dom_children(policy_dom_child($sec, 'certificates') ?? $sec, 'certificate') as $n) {
                if ($n->getAttribute('uuid') === $u['certificate'] || policy_dom_text($n, 'enabled') !== '1') { continue; }
                $names = array_merge([(string)policy_dom_text($n, 'name')], policy_hmo_list(policy_dom_text($n, 'altNames')));
                if (array_intersect(array_map('strtolower', $names), $o['domains'])) {
                    $plan['warnings'][] = "ACME: the certificate '" . policy_dom_text($n, 'name') . "' made by hand in the plugin covers some of the same names; both will be issued and renewed";
                }
            }
            if ($o['validation'] === 'http01') {
                $plan['warnings'][] = 'ACME HTTP-01: every name must resolve publicly to this firewall and port 80 on its WAN must be reachable from the internet while a certificate is issued; the plugin answers the challenge itself.';
            }
            if ($env === 'staging') {
                $plan['warnings'][] = 'ACME staging: the certificate is issued by Let\'s Encrypt\'s test CA and is not trusted by browsers. Switch to production once the staging issue works.';
            }
            $plan['warnings'][] = 'ACME: the plugin issues the certificate on its next run of the renewal job (or from Services > ACME Client on the firewall). The web GUI keeps its current certificate until the new one is selected under System > Settings > Administration; later renewals replace it in place.';
        }
    }
}
