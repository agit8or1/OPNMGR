<?php
/**
 * Agit8or Connect in OPNManager: settings, identity, keys, replay store, guarded HTTP and discovery.
 *
 * Uses the vendored PHP SDK (lib/agit8or-connect, pinned by hash). Everything here is OFF until an administrator
 * enables Connect (setting connect_enabled = 1); the endpoints answer 404 while it is off. The kill switch
 * (connect_kill_switch = 1) answers every API call 503 kill_switch and suspends every connection.
 *
 * Secrets: private keys only as a8ck1 envelopes under a key derived (HKDF-SHA256) from OPNMGR_MASTER_KEY, which
 * lives in .env, never in the database. Tokens, assertions, DPoP proofs, codes and signatures are never logged
 * or stored.
 *
 * @since 3.86.0
 */

require_once __DIR__ . '/../../lib/agit8or-connect/autoload.php';
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../audit.php';
require_once __DIR__ . '/../server_identity.php';

use Agit8or\Connect\{Addresses, Bytes, ConnectError, Json, KeyEnvelope, Keys, PrivateKey, PublicKey, ReplayStore};

const CONNECT_APP_TYPE = 'opnmgr';
const CONNECT_PROFILE = 'opnmgr-clientst0r/1';
const CONNECT_PROFILE_EXTENSION = 'opnmgr-clientst0r';
const CONNECT_DISCOVERY_PATH = '/.well-known/agit8or-connect';
const CONNECT_API = '/connect/v1';
const CONNECT_MAX_DISCOVERY_BYTES = 2097152;
const CONNECT_MAX_RESPONSE_BYTES = 1048576;
// Quick Connect responder (inc/connect/qc_responder.php): the browser page advertised as qc_authorize, and the
// extensions we implement in that role. qc-diagnostics (qc_probe) is not served, so it is not advertised or signed.
const CONNECT_QC_AUTHORIZE_PATH = '/connect_qc_authorize.php';
const CONNECT_QC_RESPONDER_EXTENSIONS = ['qc-bootstrap' => [1], 'qc-source-binding' => [1]];

// What a peer may be granted here. events:publish carries the profile's ticket events to us.
const CONNECT_SCOPES = [
    'connection:read' => ['risk' => 'read', 'description' => 'See this connection: its permissions, customers and health', 'available' => true],
    'customers:read' => ['risk' => 'read', 'description' => 'Read the names of the customers granted to the connection', 'available' => true],
    // customer-directory/1 (3.138.0): read the customers an administrator offered on this connection. Connection
    // scope only: it carries no tenant permissions and is never granted unless an administrator ticks it.
    'customers:discover' => ['risk' => 'read', 'description' => 'Read the customers offered in the customer directory (identifiers and names only)', 'available' => true],
    'events:publish' => ['risk' => 'write', 'description' => 'Send ticket lifecycle events about granted customers', 'available' => true,
                         'events' => ['connect.test', 'clientst0r.ticket.created', 'clientst0r.ticket.acknowledged', 'clientst0r.ticket.assigned',
                                      'clientst0r.ticket.status_changed', 'clientst0r.ticket.resolved', 'clientst0r.ticket.reopened']],
];
// Event types we send (profile + core). Only sent when the peer accepts them and the profile was negotiated.
const CONNECT_OUTBOUND_EVENTS = ['connect.test', 'connect.connection.revoked', 'alert.raised', 'alert.updated', 'alert.resolved',
    'opnmgr.firewall.inventory', 'opnmgr.firewall.health', 'opnmgr.vpn.status', 'opnmgr.security.posture', 'opnmgr.config.drift'];
const CONNECT_INBOUND_EVENTS = ['connect.test', 'connect.connection.revoked', 'clientst0r.ticket.created', 'clientst0r.ticket.acknowledged',
    'clientst0r.ticket.assigned', 'clientst0r.ticket.status_changed', 'clientst0r.ticket.resolved', 'clientst0r.ticket.reopened'];

if (!function_exists('connect_setting')) {
    function connect_setting(string $name, string $default = ''): string
    {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute([$name]);
            $v = $s->fetchColumn();
            return $v === false ? $default : (string)$v;
        } catch (Throwable $e) {
            return $default;
        }
    }

    function connect_set_setting(string $name, string $value): void
    {
        db()->prepare('INSERT INTO settings (`name`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')
            ->execute([$name, $value]);
    }

    function connect_enabled(): bool
    {
        return connect_setting('connect_enabled', '0') === '1';
    }

    function connect_kill_switch(): bool
    {
        return connect_setting('connect_kill_switch', '0') === '1';
    }

    /** Stable installation id, generated once (when Connect is first enabled). */
    function connect_installation_id(): string
    {
        $id = connect_setting('connect_installation_id', '');
        if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $id)) {
            $id = Bytes::uuid4();
            db()->prepare('INSERT IGNORE INTO settings (`name`, `value`) VALUES (?, ?)')->execute(['connect_installation_id', $id]);
            $id = connect_setting('connect_installation_id', $id);
        }
        return $id;
    }

    /** The public base URL peers use (https, no path). connect_public_base_url overrides the server URL. */
    function connect_base_url(): string
    {
        $u = trim(connect_setting('connect_public_base_url', ''));
        if ($u === '') {
            $u = (string)opnmgr_server_url();
        }
        return rtrim($u, '/');
    }

    function connect_discovery_url(): string
    {
        return connect_base_url() . CONNECT_DISCOVERY_PATH;
    }

    function connect_app(): array
    {
        $name = connect_setting('brand_name', '') ?: 'OPNManager';
        return ['type' => CONNECT_APP_TYPE, 'version' => defined('APP_VERSION') ? APP_VERSION : '0',
                'display_name' => mb_substr($name, 0, 60), 'installation_id' => connect_installation_id()];
    }

    /** Key envelope for private keys: a dedicated key derived from OPNMGR_MASTER_KEY (never stored). */
    function connect_cipher(): KeyEnvelope
    {
        $master = opnmgr_master_key();
        if ($master === null) {
            throw new ConnectError(KeyEnvelope::KEY_UNAVAILABLE, 'OPNMGR_MASTER_KEY is not configured; Connect keys cannot be protected', 503);
        }
        $k = hash_hkdf('sha256', $master, 32, 'agit8or-connect key-v1', 'opnmgr');
        $kid = 'opnmgr-' . substr(hash('sha256', $k), 0, 12);
        return new KeyEnvelope([$kid => $k], $kid);
    }

    function connect_audit(string $action, ?int $connectionId, string $message, array $meta = []): void
    {
        try {
            audit_log($action, ['object_type' => 'connect_connection', 'object_id' => $connectionId !== null ? (string)$connectionId : null,
                                'success' => true, 'message' => $message, 'metadata' => $meta]);
        } catch (Throwable $e) {
            error_log('OPNMGR connect: audit failed: ' . $e->getMessage());
        }
    }
}

if (!class_exists('ConnectDbReplayStore')) {
    /** ReplayStore on connect_replay: UNIQUE(namespace, sha256(key)); an expired record may be reused. */
    final class ConnectDbReplayStore implements ReplayStore
    {
        /**
         * @param int|null $now The protocol's clock when the caller has one (the Quick Connect handlers take $now), so
         *                      "expired" and the purge are judged on the same clock as the tokens; real time otherwise.
         *                      With the real clock against a past protocol time, the occasional purge deleted the
         *                      record it had just written and a replay passed (connect_qc_responder_test, 1 in 200).
         */
        /**
         * Expired records are purged on 1 add in this many; 0 never purges. Tests that run the protocol on a fixed past
         * clock set 0: stores without a clock (the rate limiter) purge on real time, and on real time every record of
         * a past-dated test vector has expired.
         */
        public static int $purgeOneIn = 200;

        public function __construct(private ?int $now = null)
        {
        }

        public function add(string $namespace, string $key, int $expiresAt): bool
        {
            $h = hash('sha256', $key);
            $now = $this->now ?? time();
            try {
                $ins = db()->prepare('INSERT INTO connect_replay (namespace, value_hash, expires_at) VALUES (?, ?, ?)
                                      ON DUPLICATE KEY UPDATE expires_at = IF(expires_at <= ?, VALUES(expires_at), expires_at)');
                $ins->execute([$namespace, $h, $expiresAt, $now]);
                // 1 = inserted, 2 = an expired record reused, 0 = still recorded (a replay).
                $n = $ins->rowCount();
                if (self::$purgeOneIn > 0 && random_int(1, self::$purgeOneIn) === 1) {
                    db()->prepare('DELETE FROM connect_replay WHERE expires_at < ?')->execute([$now - 60]);
                }
                return $n > 0;
            } catch (Throwable $e) {
                error_log('OPNMGR connect: replay store unavailable: ' . $e->getMessage());
                throw new ConnectError('replay_store_unavailable', 'replay store unavailable', 503);
            }
        }
    }
}

if (!function_exists('connect_connection')) {
    function connect_connection(int $id): ?array
    {
        $s = db()->prepare('SELECT * FROM connect_connections WHERE id = ?');
        $s->execute([$id]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function connect_connection_by_uuid(string $uuid): ?array
    {
        $s = db()->prepare('SELECT * FROM connect_connections WHERE uuid = ?');
        $s->execute([$uuid]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function connect_connections(): array
    {
        return db()->query('SELECT * FROM connect_connections ORDER BY created_at DESC')->fetchAll(PDO::FETCH_ASSOC);
    }

    function connect_update(int $id, array $set): void
    {
        if (!$set) {
            return;
        }
        $cols = implode(', ', array_map(fn($k) => "`{$k}` = ?", array_keys($set)));
        db()->prepare("UPDATE connect_connections SET {$cols} WHERE id = ?")->execute([...array_values($set), $id]);
    }

    /** New local key for a connection, stored encrypted; returns it. */
    function connect_new_local_key(int $connectionId, string $state = 'active'): PrivateKey
    {
        $key = Keys::generate();
        $kid = Keys::thumbprint($key);
        $blob = connect_cipher()->encryptPrivateKey($key, KeyEnvelope::rowAad('connect_keys', 'private_key_enc', "{$connectionId}:{$kid}"));
        db()->prepare('INSERT INTO connect_keys (connection_id, owner, kid, state, public_jwk, private_key_enc, activated_at)
                       VALUES (?, "local", ?, ?, ?, ?, ?)')
            ->execute([$connectionId, $kid, $state, json_encode(Keys::publicJwk($key)), $blob, $state === 'active' ? time() : null]);
        return $key;
    }

    function connect_local_key(int $connectionId): ?PrivateKey
    {
        $s = db()->prepare('SELECT kid, private_key_enc FROM connect_keys WHERE connection_id = ? AND owner = "local" AND state = "active" ORDER BY id DESC LIMIT 1');
        $s->execute([$connectionId]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        if (!$r || !$r['private_key_enc']) {
            return null;
        }
        return connect_cipher()->decryptPrivateKey($r['private_key_enc'], KeyEnvelope::rowAad('connect_keys', 'private_key_enc', "{$connectionId}:{$r['kid']}"));
    }

    /** @return array<string,PublicKey> keys of $owner usable for verification (active + retiring) */
    function connect_public_keys(int $connectionId, string $owner): array
    {
        $s = db()->prepare('SELECT kid, public_jwk FROM connect_keys WHERE connection_id = ? AND owner = ? AND state IN ("active","retiring")');
        $s->execute([$connectionId, $owner]);
        $out = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
            try {
                $out[$r['kid']] = Keys::fromJwk(Json::decode($r['public_jwk']));
            } catch (ConnectError) {
            }
        }
        return $out;
    }

    function connect_store_peer_key(int $connectionId, array $jwk, string $state = 'active'): string
    {
        $k = Keys::fromJwk($jwk);
        $kid = Keys::thumbprint($k);
        db()->prepare('INSERT INTO connect_keys (connection_id, owner, kid, state, public_jwk, activated_at) VALUES (?, "peer", ?, ?, ?, ?)
                       ON DUPLICATE KEY UPDATE state = VALUES(state)')
            ->execute([$connectionId, $kid, $state, json_encode(Keys::publicJwk($k)), time()]);
        return $kid;
    }

    /** Wipe every private key of a connection (revocation). */
    function connect_wipe_keys(int $connectionId): void
    {
        db()->prepare('UPDATE connect_keys SET state = "retired", private_key_enc = NULL WHERE connection_id = ?')->execute([$connectionId]);
    }
}

if (!function_exists('connect_refresh_peer_keys')) {
    /**
     * The peer rotated its key (PROTOCOL.md §11): fetch its endorsed JWKS for this connection and accept new keys
     * only if the endorsement verifies with a key we already trust. Rate-limited to once a minute per connection.
     * @return bool true when a new key was learned
     */
    function connect_refresh_peer_keys(array $c): bool
    {
        $endpoints = \Agit8or\Connect\Json::members(\Agit8or\Connect\Json::decode($c['peer_endpoints'] ?: '{}')) ?? [];
        $tpl = (string)($endpoints['jwks'] ?? '');
        if ($tpl === '' || !(new ConnectDbReplayStore())->add('jwks-refresh', (string)$c['id'] . '|' . intdiv(time(), 60), time() + 120)) {
            return false;
        }
        $url = str_replace('{connection_id}', rawurlencode((string)$c['peer_connection_id']), $tpl);
        if (connect_origin($url) !== $c['peer_origin']) {
            return false;
        }
        $resp = connect_http('GET', $url, ['Accept: application/json'], null, (bool)$c['private_network']);
        if (!$resp['ok']) {
            return false;
        }
        try {
            $ring = \Agit8or\Connect\Keys::verifyEndorsedJwks(\Agit8or\Connect\Json::decode($resp['body']), connect_public_keys((int)$c['id'], 'peer'),
                (string)$c['peer_installation_id'], (string)$c['peer_connection_id']);
        } catch (\Agit8or\Connect\ConnectError $e) {
            connect_audit('connect.peer_keys.refused', (int)$c['id'], 'Peer key set refused: ' . $e->errorCode);
            return false;
        }
        $known = connect_public_keys((int)$c['id'], 'peer');
        $learned = false;
        foreach ($ring as $kid => $k) {
            if (!isset($known[$kid])) {
                connect_store_peer_key((int)$c['id'], \Agit8or\Connect\Keys::publicJwk($k));
                $learned = true;
            }
        }
        if ($learned) {
            connect_audit('connect.peer_keys.rotated', (int)$c['id'], 'Peer published a new endorsed key');
        }
        return $learned;
    }
}

// --- guarded outbound HTTP ---------------------------------------------------------------------

if (!function_exists('connect_http')) {
    /**
     * One outbound Connect request. HTTPS only, TLS verified, no redirects, no proxies, response capped, and the
     * destination address checked AFTER DNS resolution with the SDK's classification (loopback, link-local,
     * metadata, multicast, reserved: always refused; private: only with the connection's private_network flag),
     * then pinned with CURLOPT_RESOLVE so curl cannot resolve again (DNS rebinding).
     *
     * @return array{ok:bool, status:int, body:string, headers:array, error:string, ip:string, sent:bool}
     */
    function connect_http(string $method, string $url, array $headers = [], ?string $body = null, bool $allowPrivate = false,
                          int $timeout = 10, int $maxBytes = CONNECT_MAX_RESPONSE_BYTES): array
    {
        $r = ['ok' => false, 'status' => 0, 'body' => '', 'headers' => [], 'error' => '', 'ip' => '', 'sent' => false, 'cert_expires' => null];
        // A paused instance (a restored copy) sends nothing to connected applications (3.150.0).
        require_once __DIR__ . '/../instance_control.php';
        $held = instance_delivery_blocked('Connect request');
        if ($held !== null) {
            $r['error'] = $held;
            return $r;
        }
        // Test seam: CLI only (a web request cannot set it), used by tests/agit8or_connect_test.php to route to a
        // simulated peer. Every production request takes the guarded path below.
        if (PHP_SAPI === 'cli' && isset($GLOBALS['CONNECT_TEST_TRANSPORT']) && is_callable($GLOBALS['CONNECT_TEST_TRANSPORT'])) {
            $t = ($GLOBALS['CONNECT_TEST_TRANSPORT'])($method, $url, $headers, $body);
            return array_merge($r, $t, ['ok' => ($t['status'] ?? 0) >= 200 && ($t['status'] ?? 0) < 300, 'sent' => true, 'ip' => '203.0.113.50']);
        }
        [$host, $port, $r['error']] = connect_http_target($url);
        if ($r['error'] !== '') {
            return $r;
        }
        $ips = [];
        if (Addresses::parse($host) !== null) {
            $ips = [Addresses::normalize($host)];
        } else {
            foreach ((@dns_get_record($host, DNS_A | DNS_AAAA)) ?: [] as $rec) {
                $ips[] = $rec['ip'] ?? $rec['ipv6'] ?? null;
            }
            $ips = array_values(array_filter($ips));
        }
        if (!$ips) {
            $r['error'] = 'host does not resolve';
            return $r;
        }
        foreach ($ips as $ip) {
            $c = Addresses::classify($ip);
            if ($c['refused'] || ($c['private'] && !$allowPrivate)) {
                $r['error'] = "destination address refused ({$c['category']})";
                $r['ip'] = $ip;
                return $r;
            }
        }
        $ip = $ips[0];
        $r['ip'] = $ip;
        $lit = str_contains($ip, ':') ? "[{$ip}]" : $ip;
        $buf = '';
        $hdrs = [];
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => 0,
            CURLOPT_RESOLVE => ["{$host}:{$port}:{$lit}"],
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_CONNECTTIMEOUT => min(10, $timeout),
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_USERAGENT => 'OPNManager-Agit8orConnect/1',
            CURLOPT_CERTINFO => true,   // the peer certificate's expiry, shown as connection health (3.138.0)
            CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$hdrs) {
                $kv = explode(':', $line, 2);
                if (count($kv) === 2) {
                    $hdrs[strtolower(trim($kv[0]))] = trim($kv[1]);
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use (&$buf, $maxBytes) {
                $buf .= $chunk;
                return strlen($buf) > $maxBytes ? 0 : strlen($chunk);
            },
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $ok = curl_exec($ch);
        $r['status'] = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $r['cert_expires'] = connect_cert_expiry($ch);
        $r['sent'] = (int)curl_getinfo($ch, CURLINFO_SIZE_UPLOAD) > 0 || $r['status'] > 0;
        if ($ok === false && strlen($buf) > $maxBytes) {
            $r['error'] = 'response too large';
        } elseif ($ok === false) {
            $r['error'] = 'transport error: ' . preg_replace('/[^\x20-\x7e]/', '', curl_error($ch));
        }
        curl_close($ch);
        $r['body'] = $buf;
        $r['headers'] = $hdrs;
        $r['ok'] = $r['error'] === '' && $r['status'] >= 200 && $r['status'] < 300;
        return $r;
    }

    /**
     * Host and port of an outbound Connect URL: HTTPS only, no credentials, a valid port.
     * @return array{0:string, 1:int, 2:string} host, port, error ('' when acceptable)
     */
    function connect_http_target(string $url): array
    {
        $p = parse_url($url);
        if (!$p || strtolower($p['scheme'] ?? '') !== 'https' || empty($p['host']) || isset($p['user']) || isset($p['pass'])) {
            return ['', 0, 'only https URLs without credentials are allowed'];
        }
        $port = (int)($p['port'] ?? 443);
        if ($port < 1 || $port > 65535) {
            return ['', 0, 'bad port'];
        }
        return [trim(strtolower($p['host']), '[]'), $port, ''];
    }

    /** The peer certificate's expiry (unix time) from a finished curl handle with CURLOPT_CERTINFO, or null. */
    function connect_cert_expiry(\CurlHandle $ch): ?int
    {
        $chain = curl_getinfo($ch, CURLINFO_CERTINFO);
        $exp = is_array($chain) && isset($chain[0]['Expire date']) ? strtotime((string)$chain[0]['Expire date']) : false;
        return $exp === false ? null : $exp;
    }

    /** scheme://host[:port] with the default port dropped, lower-case. */
    function connect_origin(string $url): string
    {
        $p = parse_url($url);
        if (!$p || empty($p['host'])) {
            return '';
        }
        $scheme = strtolower($p['scheme'] ?? '');
        $host = strtolower($p['host']);
        $port = $p['port'] ?? null;
        return "{$scheme}://{$host}" . (($port === null || ($scheme === 'https' && $port === 443)) ? '' : ":{$port}");
    }

    /**
     * Fetch and validate a peer's discovery document (PROTOCOL.md §4). Every endpoint must be on the discovery
     * origin; a document pointing anywhere else is refused as a whole.
     */
    function connect_fetch_discovery(string $baseOrDiscoveryUrl, bool $allowPrivate = false): array
    {
        $base = rtrim(trim($baseOrDiscoveryUrl), '/');
        $url = str_ends_with($base, CONNECT_DISCOVERY_PATH) ? $base : $base . CONNECT_DISCOVERY_PATH;
        $resp = connect_http('GET', $url, ['Accept: application/json'], null, $allowPrivate, 10, CONNECT_MAX_DISCOVERY_BYTES);
        if (!$resp['ok']) {
            throw new ConnectError(ConnectError::TRANSPORT, $resp['error'] !== '' ? $resp['error'] : "discovery answered HTTP {$resp['status']}", 502);
        }
        $doc = Json::members(Json::decode($resp['body']));
        if ($doc === null || ($doc['protocol'] ?? null) !== 'agit8or-connect' || !in_array('1', (array)($doc['versions'] ?? []), true)) {
            throw new ConnectError(ConnectError::UNSUPPORTED_VERSION, 'not an agit8or-connect/1 discovery document', 502);
        }
        $app = Json::members($doc['app'] ?? null) ?? [];
        if (!preg_match('/^[0-9a-f-]{36}$/', (string)($app['installation_id'] ?? '')) || !is_string($app['type'] ?? null)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'discovery app identity malformed', 502);
        }
        $origin = connect_origin($url);
        $endpoints = Json::members($doc['endpoints'] ?? null) ?? [];
        foreach ($endpoints as $name => $ep) {
            if (!is_string($ep) || connect_origin(str_replace(['{connection_id}', '{request_id}'], 'x', $ep)) !== $origin) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, "discovery endpoint {$name} is not on the discovery origin", 502);
            }
        }
        foreach (['pairing', 'pairing_status', 'token', 'events', 'health'] as $need) {
            if (empty($endpoints[$need])) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, "discovery lacks the {$need} endpoint", 502);
            }
        }
        return ['url' => $url, 'origin' => $origin, 'document' => $doc, 'app' => $app, 'endpoints' => $endpoints, 'cert_expires' => $resp['cert_expires'] ?? null];
    }
}

// --- the OPNMGR host kit (3.138.0) ---------------------------------------------------------------

if (!function_exists('connect_host_kit')) {
    /**
     * lib/agit8or-connect/kit/host.json, generated by the upstream tools/host_kit.py for app opnmgr and pinned by
     * PIN.json. ClientSt0r is the hub: OPNMGR is a spoke whose only allowed peer is ClientSt0r, so it never needs a
     * direct connection to rem0te or St0r. Refused unless it names this app and the catalog digest we pinned.
     */
    function connect_host_kit(): array
    {
        static $kit = null;
        if ($kit === null) {
            $root = __DIR__ . '/../../lib/agit8or-connect';
            $pin = Json::decode((string)file_get_contents("{$root}/PIN.json"));
            $k = Json::decode((string)file_get_contents("{$root}/kit/host.json"));
            if (($k['app'] ?? null) !== CONNECT_APP_TYPE || ($k['catalog_sha256'] ?? null) !== ($pin['catalog_manifest_sha256'] ?? '')
                || !is_array($k['allowed_peers'] ?? null)) {
                throw new RuntimeException('lib/agit8or-connect/kit/host.json does not match this application or the pinned catalog');
            }
            $kit = $k;
        }
        return $kit;
    }

    /** @return string[] application types OPNMGR may pair with (the hub only) */
    function connect_allowed_peers(): array
    {
        return array_values(array_filter(connect_host_kit()['allowed_peers'], 'is_string'));
    }

    /** connect_require_allowed_peer() for an app identity from discovery or a signed message. */
    function connect_require_allowed_app(mixed $app): void
    {
        connect_require_allowed_peer(is_array($app) && is_string($app['type'] ?? null) ? $app['type'] : '');
    }

    /** host.json allowed_peers, enforced in both pairing roles, Quick Connect, approval, resource calls and receipt. */
    function connect_require_allowed_peer(string $appType): void
    {
        if (!in_array($appType, connect_allowed_peers(), true)) {
            throw new ConnectError(ConnectError::ACCESS_DENIED, 'OPNManager connects only to ' . implode(', ', connect_allowed_peers())
                . ' (the hub); this application is not an allowed peer', 403);
        }
    }
}

// --- our discovery document ----------------------------------------------------------------------

if (!function_exists('connect_discovery_document')) {
    function connect_discovery_document(): array
    {
        $b = connect_base_url() . CONNECT_API;
        $caps = [];
        foreach (CONNECT_SCOPES as $scope => $s) {
            $caps[] = ['scope' => $scope, 'risk' => $s['risk'], 'description' => $s['description'], 'available' => $s['available']];
        }
        $doc = [
            'protocol' => 'agit8or-connect', 'versions' => ['1'], 'app' => connect_app(),
            'endpoints' => [
                'pairing' => "{$b}/pairing/requests",
                'pairing_status' => "{$b}/pairing/requests/{request_id}/status",
                'token' => "{$b}/token",
                'jwks' => "{$b}/connections/{connection_id}/jwks",
                'health' => "{$b}/health",
                'capabilities' => "{$b}/capabilities",
                'events' => "{$b}/events",
                'test' => "{$b}/test",
                'customer_directory' => "{$b}/customer-directory",
                'api_base' => $b,
            ],
            'capabilities' => $caps,
            'events' => CONNECT_INBOUND_EVENTS,
            'tenant_model' => ['name' => 'customer', 'description' => 'One OPNManager installation serves one MSP. A tenant is one of its customers (ids "cust-<number>"); only customers an administrator granted to the connection are reachable.'],
            'security' => ['token_auth' => ['private_key_jwt'], 'token_type' => 'DPoP', 'alg' => ['EdDSA'],
                           'access_token_max_lifetime' => 300, 'webhook_signature' => 'ed25519'],
            'msp' => ['single_msp_installation' => true],
        ];
        // Only what OPNManager serves is advertised: Quick Connect in both roles (qc_authorize = the review page,
        // qc_exchange = connect/index.php), the source binding, and the profile. Not qc-diagnostics (no qc_probe).
        $base = connect_base_url();
        $doc = \Agit8or\Connect\QuickConnect::extendDiscoveryDocument($doc, $base, $base . CONNECT_QC_AUTHORIZE_PATH, CONNECT_QC_RESPONDER_EXTENSIONS);
        $doc['extensions'][CONNECT_PROFILE_EXTENSION] = 1;
        $doc['extensions']['customer-directory'] = 1;   // inc/connect/directory.php
        return $doc;
    }

    /** Does the peer's discovery document advertise the profile (and do we, so it is negotiated)? */
    function connect_profile_negotiated(array $peerDocument): bool
    {
        $ext = \Agit8or\Connect\QuickConnect::normalizeExtensions($peerDocument['extensions'] ?? null);
        return in_array(1, $ext[CONNECT_PROFILE_EXTENSION] ?? [], true);
    }

    function connect_tenant_id(int $customerId): string
    {
        return "cust-{$customerId}";
    }
}
