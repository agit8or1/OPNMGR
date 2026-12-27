<?php
/**
 * LDAP / Active Directory password sign-in (roadmap security.sso_saml_ldap, docs/SSO.md).
 *
 * Off unless sso_ldap_enabled = 1 (no row = off). login.php offers "Directory" next to "Local account" when it is on;
 * the same per-user-and-address lockout (BruteForceProtection) and the same local second factor apply as to a local
 * password.
 *
 *   1. refuse an empty password before anything else: an LDAP simple bind with a DN and no password is an
 *      unauthenticated bind (RFC 4513 5.1.2) that many servers answer with success
 *   2. connect: ldaps://, or ldap:// with StartTLS; plain ldap:// only with sso_ldap_allow_plain = 1. The certificate is
 *      always verified (LDAP_OPT_X_TLS_REQUIRE_CERT = HARD), against sso_ldap_ca_file when set
 *   3. service bind (bind DN + password stored encrypted, inc/secrets.php), or anonymous when no bind DN is set
 *   4. search the user: the filter's {username} is replaced by the name escaped for a filter (RFC 4515,
 *      ldap_escape(LDAP_ESCAPE_FILTER)); size limit 2, and anything but exactly one entry is refused
 *   5. bind as that entry's DN with the supplied password
 *   6. groups (memberOf by default) -> role through the mapping; the account is resolved like OpenID Connect
 *      (inc/sso_accounts.php): linked identity -> e-mail address -> optional auto-provisioning
 *
 * The PHP ldap extension is optional: without it the settings page says so and nothing is attempted.
 * Test seam: $GLOBALS['OPNMGR_LDAP_TRANSPORT'] = fn(array $cfg): SsoLdapConnection replaces the extension; every check
 * above (TLS policy, escaping, entry count, empty passwords) stays in this file and runs against it.
 */

require_once __DIR__ . '/secrets.php';
require_once __DIR__ . '/brute_force_protection.php';
require_once __DIR__ . '/sso_accounts.php';

const SSO_LDAP_DEFAULT_FILTER = '(|(uid={username})(sAMAccountName={username}))';
const SSO_LDAP_DEFAULT_TIMEOUT = 5;
const SSO_LDAP_MAX_USERNAME = 256;

/** One connection to a directory server. The real one wraps the ldap extension; tests supply their own. */
interface SsoLdapConnection
{
    public function startTls(): bool;

    /** A simple bind. Never called with an empty password (see sso_ldap_authenticate). */
    public function bind(?string $dn, ?string $password): bool;

    /**
     * A subtree search.
     *
     * @param list<string> $attributes
     * @return array{ok: bool, entries: list<array{dn: string, attrs: array<string, list<string>>}>, more: bool, error: string}
     *         more = the size limit was reached (there are more entries than returned)
     */
    public function search(string $base, string $filter, array $attributes, int $sizeLimit): array;

    public function error(): string;

    public function close(): void;
}

if (!class_exists('SsoLdapExtConnection')) {
    /** The ldap extension. Options are set on the handle before the first operation opens the connection. */
    final class SsoLdapExtConnection implements SsoLdapConnection
    {
        /** @var \LDAP\Connection|false */
        private $l;

        /** @param array<string, mixed> $cfg */
        public function __construct(array $cfg)
        {
            $this->l = @ldap_connect((string)$cfg['uri']);
            if ($this->l === false) {
                return;
            }
            $t = (int)$cfg['timeout'];
            ldap_set_option($this->l, LDAP_OPT_PROTOCOL_VERSION, 3);
            ldap_set_option($this->l, LDAP_OPT_REFERRALS, 0);
            ldap_set_option($this->l, LDAP_OPT_NETWORK_TIMEOUT, $t);
            ldap_set_option($this->l, LDAP_OPT_TIMELIMIT, $t);
            ldap_set_option($this->l, LDAP_OPT_X_TLS_REQUIRE_CERT, LDAP_OPT_X_TLS_HARD);
            if ((string)$cfg['ca_file'] !== '') {
                ldap_set_option($this->l, LDAP_OPT_X_TLS_CACERTFILE, (string)$cfg['ca_file']);
            }
            // A new TLS context for this handle, so the options above apply to it and not to a context made earlier.
            // (OpenLDAP builds only; the constant is missing elsewhere.)
            if (defined('LDAP_OPT_X_TLS_NEWCTX')) {
                ldap_set_option($this->l, (int)constant('LDAP_OPT_X_TLS_NEWCTX'), 0);
            }
        }

        public function startTls(): bool
        {
            return $this->l !== false && @ldap_start_tls($this->l);
        }

        public function bind(?string $dn, ?string $password): bool
        {
            return $this->l !== false && @ldap_bind($this->l, $dn, $password);
        }

        public function search(string $base, string $filter, array $attributes, int $sizeLimit): array
        {
            if ($this->l === false) {
                return ['ok' => false, 'entries' => [], 'more' => false, 'error' => 'not connected'];
            }
            $r = @ldap_search($this->l, $base, $filter, $attributes, 0, $sizeLimit);
            $errno = ldap_errno($this->l);
            if ($r === false) {
                return ['ok' => false, 'entries' => [], 'more' => false, 'error' => ldap_error($this->l)];
            }
            $raw = ldap_get_entries($this->l, $r);
            $entries = [];
            for ($i = 0; $i < (int)($raw['count'] ?? 0); $i++) {
                $attrs = [];
                foreach ($raw[$i] as $k => $v) {
                    if (is_string($k) && is_array($v)) {
                        unset($v['count']);
                        $attrs[strtolower($k)] = array_values(array_map('strval', $v));
                    }
                }
                $entries[] = ['dn' => (string)$raw[$i]['dn'], 'attrs' => $attrs];
            }
            // 4 = sizeLimitExceeded: more entries matched than the limit allows.
            return ['ok' => true, 'entries' => $entries, 'more' => $errno === 4, 'error' => ''];
        }

        public function error(): string
        {
            return $this->l === false ? 'could not create a connection' : ldap_error($this->l);
        }

        public function close(): void
        {
            if ($this->l !== false) {
                @ldap_unbind($this->l);
                $this->l = false;
            }
        }
    }
}

if (!function_exists('sso_ldap_config')) {
    /** Whether this server can talk LDAP at all (the extension, or the test seam). */
    function sso_ldap_available(): bool
    {
        return function_exists('ldap_connect') || isset($GLOBALS['OPNMGR_LDAP_TRANSPORT']);
    }

    /**
     * The stored configuration, with the safe defaults: off, StartTLS on, plain LDAP refused, no auto-provisioning,
     * local sign-in allowed, linking by the directory's e-mail address on.
     *
     * @return array<string, mixed>
     */
    function sso_ldap_config(): array
    {
        $rows = sso_settings_rows('ldap');
        $g = fn(string $k, string $d = ''): string => array_key_exists('sso_ldap_' . $k, $rows) ? (string)$rows['sso_ldap_' . $k] : $d;
        $secret = $g('bind_password');
        $timeout = (int)$g('timeout', (string)SSO_LDAP_DEFAULT_TIMEOUT);
        return [
            'enabled'        => $g('enabled', '0') === '1',
            'label'          => trim($g('label')) !== '' ? trim($g('label')) : 'Directory',
            'uri'            => trim($g('uri')),
            'starttls'       => $g('starttls', '1') === '1',
            'allow_plain'    => $g('allow_plain', '0') === '1',
            'ca_file'        => trim($g('ca_file')),
            'bind_dn'        => trim($g('bind_dn')),
            'bind_password'  => $secret === '' ? '' : (string)(opnmgr_decrypt($secret) ?? ''),
            'base_dn'        => trim($g('base_dn')),
            'user_filter'    => trim($g('user_filter')) !== '' ? trim($g('user_filter')) : SSO_LDAP_DEFAULT_FILTER,
            'id_attr'        => strtolower(trim($g('id_attr')) !== '' ? trim($g('id_attr')) : 'entryUUID'),
            'email_attr'     => strtolower(trim($g('email_attr')) !== '' ? trim($g('email_attr')) : 'mail'),
            'group_attr'     => strtolower(trim($g('group_attr')) !== '' ? trim($g('group_attr')) : 'memberOf'),
            'timeout'        => max(1, min(30, $timeout)),
            'role_map'       => sso_oidc_parse_role_map($g('role_map')),
            'default_role'   => in_array($g('default_role'), OPNMGR_ROLES_FOR_SSO, true) ? $g('default_role') : '',
            'auto_provision' => $g('auto_provision', '0') === '1',
            'link_by_email'  => $g('link_by_email', '1') === '1',
            'role_sync'      => $g('role_sync', '0') === '1',
            'local_login'    => $g('local_login', '1') !== '0',
        ];
    }

    /**
     * What is wrong with a configuration, or '' when it can be used. Enforces the transport policy: TLS unless plain
     * LDAP was explicitly allowed.
     *
     * @param array<string, mixed> $cfg
     */
    function sso_ldap_config_error(array $cfg): string
    {
        if (!preg_match('~^(ldaps?)://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?/?$~', (string)$cfg['uri'], $m)) {
            return 'the server must be ldaps://host[:port] or ldap://host[:port]';
        }
        if ($m[1] === 'ldap' && !$cfg['starttls'] && !$cfg['allow_plain']) {
            return 'ldap:// needs StartTLS unless unencrypted LDAP is explicitly allowed';
        }
        if ($cfg['base_dn'] === '') {
            return 'a search base is required';
        }
        $f = (string)$cfg['user_filter'];
        if (!str_contains($f, '{username}') || $f[0] !== '(' || substr_count($f, '(') !== substr_count($f, ')')) {
            return 'the user filter must be a parenthesised LDAP filter containing {username}';
        }
        if ($cfg['ca_file'] !== '' && (!str_starts_with((string)$cfg['ca_file'], '/') || !is_readable((string)$cfg['ca_file']))) {
            return 'the CA file must be an absolute path the web server can read';
        }
        if ($cfg['bind_dn'] !== '' && $cfg['bind_password'] === '') {
            return 'a bind DN needs its password';
        }
        return '';
    }

    /** RFC 4515 escaping of a value placed in a search filter: \ * ( ) and NUL (the ldap_escape filter set). */
    function sso_ldap_escape_filter(string $value): string
    {
        if (function_exists('ldap_escape')) {
            return ldap_escape($value, '', LDAP_ESCAPE_FILTER);
        }
        return strtr($value, ['\\' => '\\5c', '*' => '\\2a', '(' => '\\28', ')' => '\\29', "\0" => '\\00']);
    }

    /**
     * Group names an entry's group attribute values stand for: each value itself (a DN) and, for a DN, the value of
     * its first RDN (CN=NOC Admins,OU=Groups,... -> NOC Admins), so the mapping can name either.
     *
     * @param list<string> $values
     * @return list<string>
     */
    function sso_ldap_group_names(array $values): array
    {
        $out = [];
        foreach ($values as $v) {
            $out[] = $v;
            if (preg_match('/^[A-Za-z][A-Za-z0-9-]*=((?:[^,\\\\]|\\\\.)+)(,|$)/', $v, $m)) {
                $out[] = stripslashes($m[1]);
            }
        }
        return array_values(array_unique($out));
    }

    /**
     * A printable identifier: objectGUID and other binary values become hex.
     *
     * @param list<string> $values
     */
    function sso_ldap_id_value(array $values): string
    {
        $v = (string)($values[0] ?? '');
        return $v !== '' && (!mb_check_encoding($v, 'UTF-8') || preg_match('/[\x00-\x1f]/', $v)) ? bin2hex($v) : $v;
    }

    /** @param array<string, mixed> $cfg */
    function sso_ldap_open(array $cfg): ?SsoLdapConnection
    {
        if (isset($GLOBALS['OPNMGR_LDAP_TRANSPORT']) && is_callable($GLOBALS['OPNMGR_LDAP_TRANSPORT'])) {
            return ($GLOBALS['OPNMGR_LDAP_TRANSPORT'])($cfg);
        }
        return function_exists('ldap_connect') ? new SsoLdapExtConnection($cfg) : null;
    }

    /**
     * Authenticate a user name and password against the directory. Nothing about the account is decided here.
     *
     * @param array<string, mixed> $cfg
     * @return array{ok: bool, code: string, error: string, identity: ?array<string, mixed>}
     */
    function sso_ldap_authenticate(string $username, string $password, array $cfg): array
    {
        $no = fn(string $code, string $why): array => ['ok' => false, 'code' => $code, 'error' => $why, 'identity' => null];
        // An empty password would make the user bind below an unauthenticated bind that succeeds (RFC 4513 5.1.2).
        if ($password === '') {
            return $no('credentials', 'empty password refused');
        }
        if ($username === '' || strlen($username) > SSO_LDAP_MAX_USERNAME || preg_match('/[\x00-\x1f\x7f]/', $username)) {
            return $no('credentials', 'user name empty, too long or with control characters');
        }
        if (!$cfg['enabled']) {
            return $no('disabled', 'directory sign-in is not enabled');
        }
        $bad = sso_ldap_config_error($cfg);
        if ($bad !== '') {
            return $no('unavailable', 'configuration: ' . $bad);
        }
        $conn = sso_ldap_open($cfg);
        if ($conn === null) {
            return $no('unavailable', 'LDAP support is not installed on this server');
        }
        try {
            return sso_ldap_authenticate_on($conn, $username, $password, $cfg);
        } finally {
            $conn->close();
        }
    }

    /**
     * @param array<string, mixed> $cfg
     * @return array{ok: bool, code: string, error: string, identity: ?array<string, mixed>}
     */
    function sso_ldap_authenticate_on(SsoLdapConnection $conn, string $username, string $password, array $cfg): array
    {
        $no = fn(string $code, string $why): array => ['ok' => false, 'code' => $code, 'error' => $why, 'identity' => null];
        if (str_starts_with(strtolower((string)$cfg['uri']), 'ldap://') && $cfg['starttls'] && !$conn->startTls()) {
            return $no('unavailable', 'StartTLS failed: ' . $conn->error());
        }
        $serviceOk = $cfg['bind_dn'] !== '' ? $conn->bind((string)$cfg['bind_dn'], (string)$cfg['bind_password']) : $conn->bind(null, null);
        if (!$serviceOk) {
            return $no('unavailable', 'service bind failed: ' . $conn->error());
        }
        $filter = str_replace('{username}', sso_ldap_escape_filter($username), (string)$cfg['user_filter']);
        $attrs = array_values(array_unique([$cfg['id_attr'], $cfg['email_attr'], $cfg['group_attr'], 'givenname', 'sn', 'uid', 'samaccountname']));
        $r = $conn->search((string)$cfg['base_dn'], $filter, $attrs, 2);
        if (!$r['ok']) {
            return $no('unavailable', 'search failed: ' . $r['error']);
        }
        if (count($r['entries']) > 1 || $r['more']) {
            return $no('credentials', 'the user name matches more than one directory entry');
        }
        if (count($r['entries']) === 0) {
            return $no('credentials', 'no directory entry for this user name');
        }
        $entry = $r['entries'][0];
        if ($entry['dn'] === '') {
            return $no('credentials', 'the directory entry has no DN');
        }
        if (!$conn->bind($entry['dn'], $password)) {
            return $no('credentials', 'wrong password');
        }
        $a = $entry['attrs'];
        $first = fn(string $k): ?string => isset($a[$k][0]) && $a[$k][0] !== '' ? (string)$a[$k][0] : null;
        $subject = sso_ldap_id_value($a[$cfg['id_attr']] ?? []);
        return ['ok' => true, 'code' => '', 'error' => '', 'identity' => [
            'method' => 'ldap', 'provider' => strtolower((string)$cfg['base_dn']),
            'subject' => $subject !== '' ? $subject : 'dn:' . strtolower($entry['dn']),
            'email' => $first($cfg['email_attr']), 'groups' => sso_ldap_group_names($a[$cfg['group_attr']] ?? []),
            'username' => $first('samaccountname') ?? $first('uid') ?? $username,
            'given_name' => $first('givenname'), 'family_name' => $first('sn'), 'dn' => $entry['dn'],
        ]];
    }

    /**
     * A sign-in from login.php: authenticate, resolve the account, then the session or the pending second factor.
     * login.php keeps the lockout bookkeeping, exactly as for a local password.
     *
     * @return array{result: bool|string, code: string} result: true (signed in), '2fa' (local second factor due), false
     */
    function sso_ldap_login(string $username, string $password, ?array $cfg = null): array
    {
        $cfg ??= sso_ldap_config();
        $auth = sso_ldap_authenticate($username, $password, $cfg);
        if (!$auth['ok']) {
            sso_audit_failure('ldap', $auth['code'], $auth['error'], null, substr($username, 0, 64));
            return ['result' => false, 'code' => $auth['code']];
        }
        $res = sso_resolve_identity($auth['identity'], $cfg);
        if ($res['user'] === null) {
            sso_audit_failure('ldap', $res['code'], $res['error'], $res['user_id'], substr($username, 0, 64));
            return ['result' => false, 'code' => $res['code']];
        }
        $done = sso_complete_login($res['user'], 'ldap', false, ['provider' => $auth['identity']['provider'], 'via' => $res['via']]);
        return ['result' => $done === '2fa' ? '2fa' : true, 'code' => ''];
    }

    /**
     * Settings page check: connect, StartTLS, service bind and a search of the base (no user password involved).
     *
     * @param array<string, mixed> $cfg
     * @return array{ok: bool, text: string}
     */
    function sso_ldap_test(array $cfg): array
    {
        $bad = sso_ldap_config_error($cfg);
        if ($bad !== '') {
            return ['ok' => false, 'text' => 'Not usable: ' . $bad . '.'];
        }
        $conn = sso_ldap_open($cfg);
        if ($conn === null) {
            return ['ok' => false, 'text' => 'LDAP support is not installed on this server.'];
        }
        try {
            if (str_starts_with(strtolower((string)$cfg['uri']), 'ldap://') && $cfg['starttls'] && !$conn->startTls()) {
                return ['ok' => false, 'text' => 'StartTLS failed: ' . $conn->error()];
            }
            $ok = $cfg['bind_dn'] !== '' ? $conn->bind((string)$cfg['bind_dn'], (string)$cfg['bind_password']) : $conn->bind(null, null);
            if (!$ok) {
                return ['ok' => false, 'text' => 'The service bind failed: ' . $conn->error()];
            }
            $r = $conn->search((string)$cfg['base_dn'], '(objectClass=*)', ['dn'], 1);
            return $r['ok'] ? ['ok' => true, 'text' => 'Connected, bound and searched the base DN.']
                : ['ok' => false, 'text' => 'Bound, but the search of the base DN failed: ' . $r['error']];
        } finally {
            $conn->close();
        }
    }
}
