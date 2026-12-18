<?php
/**
 * Security Center: threat-intelligence feed engine.
 *
 *   fetch (HTTPS only, certificate validated, SSRF-pinned, redirects re-validated, size and time capped,
 *          conditional GET)
 *   -> parse (per-format parser; only the provider's declared data types are accepted)
 *   -> normalise and screen (security_net_normalize: special-use ranges and over-broad prefixes refused;
 *          domains and URLs validated as such, never converted to addresses)
 *   -> de-duplicate and sort
 *   -> decide: unchanged | activate | hold for review (unexpectedly large change) | reject (empty, malformed,
 *          over the entry limit)
 *   -> version (last-known-good kept; earlier versions re-activatable = rollback)
 *
 * A failed, empty or malformed refresh never replaces the active dataset. Nothing here touches a firewall: the
 * active datasets are consumed by enforcement (IP reputation policies) separately.
 *
 * Test seam: $GLOBALS['SECURITY_FEED_TRANSPORT'] = fn(string $url, array $headers, int $maxBytes): array
 * returning ['status'=>int, 'headers'=>array(lowercase=>value), 'body'=>string, 'error'=>string, 'truncated'=>bool].
 * Every hop passes the same SSRF validation and address pinning as the real transport before the seam is called, and
 * $headers are what that hop would really send (a redirect to another origin drops the credential).
 *
 * @since 3.88.0
 */

require_once __DIR__ . '/net.php';
require_once __DIR__ . '/../integrations/http.php';
require_once __DIR__ . '/../crypto.php';

const SECURITY_FEED_FORMATS = [
    'plain'          => 'One address or CIDR per line; # and ; start comments',
    'spamhaus_json'  => 'Spamhaus DROP JSON lines ({"cidr": ...})',
    'dshield'        => 'DShield block list (start, end, prefix length; tab separated)',
    'csv_first'      => 'CSV, first column (header and # comments skipped)',
    'abuseipdb_json' => 'AbuseIPDB blacklist JSON (ipAddress, abuseConfidenceScore)',
    'domain_list'    => 'One domain per line (hosts-file lines accepted)',
    'url_list'       => 'One URL per line',
];
const SECURITY_FEED_DATA_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'geo'];
const SECURITY_FEED_CATEGORIES = ['reputation' => 'General reputation', 'c2' => 'Command and control', 'botnet' => 'Botnet',
    'abuse' => 'Abusive sources', 'anonymity' => 'Anonymity services', 'malware_url' => 'Malware URLs and domains',
    'geo' => 'Geolocation', 'custom' => 'Custom'];
const SECURITY_FEED_MIN_REFRESH_FLOOR = 15;

if (!function_exists('security_setting')) {
    function security_setting(string $name, string $default = ''): string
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

    function security_feed_event(int $providerId, string $kind, string $detail, ?string $actor = null): void
    {
        db()->prepare('INSERT INTO security_feed_events (provider_id, at, kind, detail, actor) VALUES (?, NOW(), ?, ?, ?)')
            ->execute([$providerId, $kind, mb_substr($detail, 0, 500), $actor]);
    }

    function security_feed_get(int $id): ?array
    {
        $s = db()->prepare('SELECT * FROM security_feed_providers WHERE id = ?');
        $s->execute([$id]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        return $r ?: null;
    }

    function security_feed_types(array $p): array
    {
        return array_values(array_intersect(SECURITY_FEED_DATA_TYPES, array_map('trim', explode(',', (string)$p['data_types']))));
    }
}

// --- transport ------------------------------------------------------------------------------------------------

/** Request headers that may follow a redirect to another origin. Everything else (API keys, Authorization, Cookie) is dropped. */
const SECURITY_FEED_CROSS_ORIGIN_HEADERS = ['accept', 'if-none-match', 'if-modified-since'];
const SECURITY_FEED_MAX_REDIRECTS = 3;
const SECURITY_FEED_MAX_LOCATION = 2048;

if (!function_exists('security_feed_http')) {
    /**
     * GET a feed. HTTPS only, certificate verified; every hop (up to 3 redirects) is SSRF-validated and DNS-pinned again; the
     * body is capped and a larger body is an error, never a silently truncated dataset (unless $allowTruncate, used by Test
     * connection). $timeout is the deadline for the whole download, redirects included.
     *
     * $secrets are the credential values carried by $url or $headers (security_feed_request() returns them). They decide
     * what a redirect may take along:
     *   - same origin (scheme, host, port): the request is repeated with the same headers;
     *   - another origin: only Accept and the conditional-GET headers follow; Authorization, Cookie and the provider's key
     *     header never do. A feed whose key is in the URL is never redirected to another origin (the key would go too).
     * Secrets are removed from every error string, and the returned url never carries them.
     *
     * @param list<string> $secrets
     * @return array{ok:bool, status:int, headers:array, body:string, error:string, truncated:bool, url:string}
     */
    function security_feed_http(string $url, array $headers, int $maxBytes, int $timeout, bool $allowTruncate = false, array $secrets = []): array
    {
        $secrets = array_values(array_filter(array_map('strval', $secrets), fn($s) => $s !== ''));
        $out = ['ok' => false, 'status' => 0, 'headers' => [], 'body' => '', 'error' => '', 'truncated' => false,
                'url' => security_feed_redact_secrets($url, $secrets)];
        $done = function (string $error = '') use (&$out, $secrets): array {
            if ($error !== '') {
                $out['error'] = security_feed_redact_secrets($error, $secrets);
            }
            return $out;
        };
        $origin = security_feed_origin($url);
        $keyInUrl = security_feed_contains_secret($url, $secrets);
        $send = $headers;
        $timeout = max(1, $timeout);
        $deadline = microtime(true) + $timeout;
        for ($hop = 0; $hop <= SECURITY_FEED_MAX_REDIRECTS; $hop++) {
            if (strtolower((string)parse_url($url, PHP_URL_SCHEME)) !== 'https') {
                return $done('only https feed URLs are allowed');
            }
            $left = $deadline - microtime(true);
            if ($left <= 0) {
                return $done("the download did not finish within {$timeout} seconds (redirects included)");
            }
            $hopTimeout = max(1, min($timeout, (int)ceil($left)));
            if (isset($GLOBALS['SECURITY_FEED_TRANSPORT']) && is_callable($GLOBALS['SECURITY_FEED_TRANSPORT'])) {
                // The test seam gets exactly the checks the real transport makes before connecting.
                $pin = integration_pin_target($url, false);
                if (!$pin['ok']) {
                    return $done($pin['error']);
                }
                $r = ($GLOBALS['SECURITY_FEED_TRANSPORT'])($url, $send, $maxBytes);
                $r += ['status' => 0, 'headers' => [], 'body' => '', 'error' => '', 'truncated' => false];
            } else {
                $r = security_feed_curl($url, $send, $maxBytes, $hopTimeout);
            }
            $out['status'] = (int)$r['status'];
            $out['headers'] = $r['headers'];
            $out['url'] = security_feed_redact_secrets($url, $secrets);
            if ($r['error'] !== '') {
                return $done((string)$r['error']);
            }
            if ($out['status'] >= 300 && $out['status'] < 400 && $out['status'] !== 304) {
                $loc = (string)($r['headers']['location'] ?? '');
                if ($loc === '') {
                    return $done("redirect without a location (HTTP {$out['status']})");
                }
                if ($hop === SECURITY_FEED_MAX_REDIRECTS) {
                    break;
                }
                [$next, $why] = security_feed_resolve_location($url, $loc);
                if ($next === null) {
                    return $done($why);
                }
                if (security_feed_origin($next) !== $origin) {
                    if ($keyInUrl || security_feed_contains_secret($next, $secrets)) {
                        return $done('redirect to another host refused: this feed sends its API key in the URL, which would be passed on');
                    }
                    $send = security_feed_cross_origin_headers($send, $secrets);
                }
                $url = $next;
                continue;
            }
            if ($r['truncated'] && !$allowTruncate) {
                return $done('response larger than the ' . $maxBytes . '-byte limit');
            }
            $out['body'] = (string)$r['body'];
            $out['truncated'] = (bool)$r['truncated'];
            $out['ok'] = $out['status'] === 200 || $out['status'] === 304;
            return $done($out['ok'] ? '' : "HTTP {$out['status']}");
        }
        return $done('too many redirects (more than ' . SECURITY_FEED_MAX_REDIRECTS . ')');
    }

    /** "scheme://host:port" with the host lowercased and the default port filled in; '' for an unusable URL. */
    function security_feed_origin(string $url): string
    {
        $p = parse_url($url);
        if (!is_array($p) || empty($p['scheme']) || !isset($p['host']) || $p['host'] === '') {
            return '';
        }
        $scheme = strtolower($p['scheme']);
        $port = (int)($p['port'] ?? ($scheme === 'https' ? 443 : ($scheme === 'http' ? 80 : 0)));
        return $scheme . '://' . rtrim(strtolower($p['host']), '.') . ':' . $port;
    }

    /** Every form a secret may take in a URL or a message: raw and percent-encoded (either case, + or %20 for spaces). */
    function security_feed_secret_forms(string $secret): array
    {
        if ($secret === '') {
            return [];
        }
        $forms = [$secret, rawurlencode($secret), urlencode($secret)];
        return array_values(array_unique(array_merge($forms, array_map('strtolower', $forms))));
    }

    function security_feed_contains_secret(string $text, array $secrets): bool
    {
        foreach ($secrets as $s) {
            foreach (security_feed_secret_forms((string)$s) as $f) {
                if (stripos($text, $f) !== false) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Remove secrets (raw and encoded) and every URL query string from a message. */
    function security_feed_redact_secrets(string $text, array $secrets): string
    {
        $forms = [];
        foreach ($secrets as $s) {
            $forms = array_merge($forms, security_feed_secret_forms((string)$s));
        }
        usort($forms, fn($a, $b) => strlen($b) <=> strlen($a));   // longest first: an encoded form contains the raw prefix
        if ($forms) {
            $text = str_ireplace($forms, '[redacted]', $text);
        }
        return (string)preg_replace('#(https?://[^\s?]+)\?\S*#i', '$1?[redacted]', $text);
    }

    /** The headers that may follow a redirect to another origin (see SECURITY_FEED_CROSS_ORIGIN_HEADERS). */
    function security_feed_cross_origin_headers(array $headers, array $secrets): array
    {
        $keep = [];
        foreach ($headers as $h) {
            $name = strtolower(trim((string)strstr((string)$h, ':', true)));
            if (in_array($name, SECURITY_FEED_CROSS_ORIGIN_HEADERS, true) && !security_feed_contains_secret((string)$h, $secrets)) {
                $keep[] = $h;
            }
        }
        return $keep;
    }

    /**
     * Resolve a Location header against the URL that returned it (RFC 3986 section 5.2: absolute, network-path "//host/x",
     * absolute-path "/x", relative-path "x" and "../x", query-only "?x"). The fragment is dropped. Refused: an over-long or
     * malformed Location, credentials in the URL, and any scheme but https.
     *
     * @return array{0:?string, 1:string} [url, ''] or [null, reason]
     */
    function security_feed_resolve_location(string $base, string $location): array
    {
        $location = trim($location, " \t");
        if ($location === '' || strlen($location) > SECURITY_FEED_MAX_LOCATION) {
            return [null, 'redirect refused: the location is empty or longer than ' . SECURITY_FEED_MAX_LOCATION . ' characters'];
        }
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $location)) {
            return [null, 'redirect refused: the location contains spaces, control characters or backslashes'];
        }
        $re = '~^(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$~s';
        if (!preg_match($re, $location, $r, PREG_UNMATCHED_AS_NULL) || !preg_match($re, $base, $b, PREG_UNMATCHED_AS_NULL)) {
            return [null, 'redirect refused: the location is not a valid URL'];
        }
        [$rs, $ra, $rp, $rq] = [$r[1], $r[2], (string)$r[3], $r[4]];
        [$bs, $ba, $bp, $bq] = [$b[1], $b[2], (string)$b[3], $b[4]];
        if ($rs !== null) {
            [$s, $a, $p, $q] = [$rs, $ra, security_feed_remove_dot_segments($rp), $rq];
        } elseif ($ra !== null) {
            [$s, $a, $p, $q] = [$bs, $ra, security_feed_remove_dot_segments($rp), $rq];
        } elseif ($rp === '') {
            [$s, $a, $p, $q] = [$bs, $ba, $bp, $rq ?? $bq];
        } else {
            if ($rp[0] === '/') {
                $p = security_feed_remove_dot_segments($rp);
            } else {
                $merged = ($ba !== null && $bp === '') ? '/' . $rp : substr($bp, 0, (int)strrpos($bp, '/') + (str_contains($bp, '/') ? 1 : 0)) . $rp;
                $p = security_feed_remove_dot_segments($merged);
            }
            [$s, $a, $q] = [$bs, $ba, $rq];
        }
        if (strtolower((string)$s) !== 'https') {
            return [null, 'redirect to a non-HTTPS URL refused (only https is allowed)'];
        }
        if ($a === null || $a === '') {
            return [null, 'redirect refused: the location has no host'];
        }
        if (str_contains($a, '@')) {
            return [null, 'redirect refused: the location carries credentials (user@host)'];
        }
        if ($p !== '' && $p[0] !== '/') {
            $p = '/' . $p;
        }
        $url = 'https://' . $a . $p . ($q !== null ? '?' . $q : '');
        if (strlen($url) > SECURITY_FEED_MAX_LOCATION) {
            return [null, 'redirect refused: the location is longer than ' . SECURITY_FEED_MAX_LOCATION . ' characters'];
        }
        return [$url, ''];
    }

    /** RFC 3986 section 5.2.4. */
    function security_feed_remove_dot_segments(string $path): string
    {
        $out = [];
        $in = $path;
        while ($in !== '') {
            if (str_starts_with($in, '../')) {
                $in = substr($in, 3);
            } elseif (str_starts_with($in, './')) {
                $in = substr($in, 2);
            } elseif (str_starts_with($in, '/./')) {
                $in = substr($in, 2);
            } elseif ($in === '/.') {
                $in = '/';
            } elseif (str_starts_with($in, '/../')) {
                $in = substr($in, 3);
                array_pop($out);
            } elseif ($in === '/..') {
                $in = '/';
                array_pop($out);
            } elseif ($in === '.' || $in === '..') {
                $in = '';
            } else {
                $n = strpos($in, '/', $in[0] === '/' ? 1 : 0);
                $seg = $n === false ? $in : substr($in, 0, $n);
                $out[] = $seg;
                $in = $n === false ? '' : substr($in, $n);
            }
        }
        return implode('', $out);
    }

    /** The fixed curl options for one hop: no redirects followed by curl, https only, TLS verified, address pinned, no proxy. */
    function security_feed_curl_options(array $parts, string $ip, array $headers, int $timeout): array
    {
        $ipLit = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        return [
            CURLOPT_HTTPGET => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => 0,
            CURLOPT_RESOLVE => [$parts['host'] . ':' . $parts['port'] . ':' . $ipLit],
            CURLOPT_CONNECTTIMEOUT => min(15, $timeout), CURLOPT_TIMEOUT => $timeout, CURLOPT_HTTPHEADER => $headers,
            CURLOPT_USERAGENT => 'OPNManager-ThreatIntel/1', CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROXY => '', CURLOPT_NOSIGNAL => true, CURLOPT_ENCODING => '',
        ];
    }

    function security_feed_curl(string $url, array $headers, int $maxBytes, int $timeout): array
    {
        $r = ['status' => 0, 'headers' => [], 'body' => '', 'error' => '', 'truncated' => false];
        $pin = integration_pin_target($url, false);
        if (!$pin['ok']) {
            $r['error'] = $pin['error'];
            return $r;
        }
        $body = '';
        $hdrs = [];
        $truncated = false;
        $ch = curl_init($url);
        curl_setopt_array($ch, security_feed_curl_options($pin['parts'], $pin['ip'], $headers, $timeout) + [
            CURLOPT_WRITEFUNCTION => function ($c, $chunk) use (&$body, &$truncated, $maxBytes) {
                if (strlen($body) + strlen($chunk) > $maxBytes) {
                    $body .= substr($chunk, 0, $maxBytes - strlen($body));
                    $truncated = true;
                    return 0;   // abort the transfer
                }
                $body .= $chunk;
                return strlen($chunk);
            },
            CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$hdrs) {
                if (preg_match('#^HTTP/\S+\s+\d+#', $line)) {
                    $hdrs = [];
                } elseif (strpos($line, ':') !== false) {
                    [$k, $v] = explode(':', $line, 2);
                    $hdrs[strtolower(trim($k))] = trim($v);
                }
                return strlen($line);
            },
        ]);
        curl_exec($ch);
        $errno = curl_errno($ch);
        $r['status'] = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($errno && !($truncated && $errno === CURLE_WRITE_ERROR)) {
            $r['error'] = curl_error($ch);
        }
        curl_close($ch);
        $r['body'] = $body;
        $r['headers'] = $hdrs;
        $r['truncated'] = $truncated;
        return $r;
    }
}

// --- parsing --------------------------------------------------------------------------------------------------

if (!function_exists('security_feed_normalize_domain')) {
    /** @return array{ok:bool, value:string, reason:string} */
    function security_feed_normalize_domain(string $raw): array
    {
        $d = rtrim(strtolower(trim($raw)), '.');
        if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7e]/', $d)) {
            $d = (string)idn_to_ascii($d, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        }
        if ($d === '' || strlen($d) > 253 || !str_contains($d, '.')) {
            return ['ok' => false, 'value' => '', 'reason' => 'not a domain name'];
        }
        foreach (explode('.', $d) as $label) {
            if (!preg_match('/^(?!-)[a-z0-9_-]{1,63}(?<!-)$/', $label)) {
                return ['ok' => false, 'value' => '', 'reason' => 'not a domain name'];
            }
        }
        if (filter_var($d, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'value' => '', 'reason' => 'an IP address in a domain feed'];
        }
        if (in_array($d, ['localhost', 'local', 'localdomain'], true) || preg_match('/\.(local|localhost|internal|arpa|test|invalid|example)$/', $d)) {
            return ['ok' => false, 'value' => '', 'reason' => 'special-use domain'];
        }
        return ['ok' => true, 'value' => $d, 'reason' => ''];
    }

    /** @return array{ok:bool, value:string, reason:string} */
    function security_feed_normalize_url(string $raw): array
    {
        $u = trim($raw);
        if (strlen($u) > 2048 || preg_match('/[\x00-\x20\x7f]/', $u)) {
            return ['ok' => false, 'value' => '', 'reason' => 'not a URL'];
        }
        $p = parse_url($u);
        if (!$p || !in_array(strtolower($p['scheme'] ?? ''), ['http', 'https'], true) || empty($p['host'])) {
            return ['ok' => false, 'value' => '', 'reason' => 'not an http(s) URL'];
        }
        return ['ok' => true, 'value' => $u, 'reason' => ''];
    }

    /**
     * Parse a feed body.
     *
     * @return array{entries:array<string,int|null>, rejected:int, sample:array, lines:int}
     *   entries: canonical value => confidence (null when the provider gives none). Entries below the provider's
     *   confidence threshold are dropped and counted as rejected ("below confidence threshold").
     */
    function security_feed_parse(string $format, string $body, array $types, ?int $threshold = null, bool $allowPrivate = false): array
    {
        $entries = [];
        $rejected = 0;
        $sample = [];
        $lines = 0;
        $reject = function (string $line, string $why) use (&$rejected, &$sample) {
            $rejected++;
            if (count($sample) < 20) {
                $sample[] = ['line' => mb_substr($line, 0, 80), 'reason' => $why];
            }
        };
        $acceptIp = function (string $raw, ?int $conf, string $line) use (&$entries, $types, $reject, $threshold, $allowPrivate) {
            $n = security_net_normalize($raw, $allowPrivate);
            if (!$n['ok']) {
                $reject($line, $n['reason']);
                return;
            }
            if (!in_array('ipv' . $n['family'], $types, true)) {
                $reject($line, 'IPv' . $n['family'] . ' is not a declared data type of this feed');
                return;
            }
            if ($threshold !== null && $conf !== null && $conf < $threshold) {
                $reject($line, 'below confidence threshold');
                return;
            }
            $prev = $entries[$n['value']] ?? null;
            $entries[$n['value']] = ($prev === null || $conf === null) ? ($conf ?? $prev) : max($prev, $conf);
        };

        if ($format === 'abuseipdb_json') {
            $doc = json_decode($body, true);
            if (!is_array($doc) || !isset($doc['data']) || !is_array($doc['data'])) {
                return ['entries' => [], 'rejected' => 1, 'sample' => [['line' => mb_substr($body, 0, 80), 'reason' => 'not AbuseIPDB JSON']], 'lines' => 1];
            }
            foreach ($doc['data'] as $row) {
                $lines++;
                $ip = is_array($row) ? (string)($row['ipAddress'] ?? '') : '';
                $conf = is_array($row) && is_numeric($row['abuseConfidenceScore'] ?? null) ? max(0, min(100, (int)$row['abuseConfidenceScore'])) : null;
                $acceptIp($ip, $conf, $ip);
            }
            return ['entries' => $entries, 'rejected' => $rejected, 'sample' => $sample, 'lines' => $lines];
        }

        $first = true;
        foreach (preg_split('/\r\n|\n|\r/', $body) as $line) {
            $t = trim($line);
            if ($t === '' || $t[0] === '#' || $t[0] === ';') {
                continue;
            }
            $lines++;
            switch ($format) {
                case 'spamhaus_json':
                    $row = json_decode($t, true);
                    if (!is_array($row)) {
                        $reject($t, 'not a JSON line');
                    } elseif (isset($row['cidr'])) {
                        $acceptIp((string)$row['cidr'], null, $t);
                    } else {
                        $lines--;   // metadata line ({"type":"metadata",...})
                    }
                    break;
                case 'dshield':
                    $cols = preg_split('/\s+/', $t);
                    if ($first && !filter_var($cols[0] ?? '', FILTER_VALIDATE_IP)) {
                        $lines--;   // header row ("Start End Netblock ...")
                        break;
                    }
                    if (count($cols) < 3 || !ctype_digit($cols[2])) {
                        $reject($t, 'not a DShield row');
                    } else {
                        $acceptIp($cols[0] . '/' . $cols[2], null, $t);
                    }
                    break;
                case 'csv_first':
                    $col = trim((string)(str_getcsv($t)[0] ?? ''), " \"'");
                    if ($first && !security_net_normalize($col, true)['ok'] && !filter_var(explode('/', $col)[0], FILTER_VALIDATE_IP)) {
                        $lines--;   // header row
                        break;
                    }
                    $acceptIp($col, null, $t);
                    break;
                case 'domain_list':
                    $tok = preg_split('/\s+/', $t);
                    $name = (count($tok) >= 2 && filter_var($tok[0], FILTER_VALIDATE_IP)) ? $tok[1] : $tok[0];  // hosts-file form
                    $n = security_feed_normalize_domain($name);
                    if (!in_array('domain', $types, true)) {
                        $reject($t, 'domain is not a declared data type of this feed');
                    } elseif (!$n['ok']) {
                        $reject($t, $n['reason']);
                    } else {
                        $entries[$n['value']] = null;
                    }
                    break;
                case 'url_list':
                    $n = security_feed_normalize_url($t);
                    if (!in_array('url', $types, true)) {
                        $reject($t, 'URL is not a declared data type of this feed');
                    } elseif (!$n['ok']) {
                        $reject($t, $n['reason']);
                    } else {
                        $entries[$n['value']] = null;
                    }
                    break;
                case 'plain':
                default:
                    // First token; trailing "; comment" or "# comment" ignored.
                    $tok = preg_split('/[\s;#,]+/', $t)[0];
                    $acceptIp($tok, null, $t);
                    break;
            }
            $first = false;
        }
        return ['entries' => $entries, 'rejected' => $rejected, 'sample' => $sample, 'lines' => $lines];
    }

    /** Canonical dataset text: sorted "value[\tconfidence]" lines. */
    function security_feed_serialize(array $entries): string
    {
        ksort($entries, SORT_STRING);
        $out = [];
        foreach ($entries as $v => $c) {
            $out[] = $c === null ? $v : $v . "\t" . (int)$c;
        }
        return implode("\n", $out);
    }

    /** @return array<string,int|null> */
    function security_feed_unserialize(?string $blob): array
    {
        if ($blob === null || $blob === '') {
            return [];
        }
        $text = @gzuncompress($blob);
        if ($text === false || $text === '') {
            return [];
        }
        $out = [];
        foreach (explode("\n", $text) as $line) {
            $p = explode("\t", $line);
            $out[$p[0]] = isset($p[1]) ? (int)$p[1] : null;
        }
        return $out;
    }
}

// --- refresh --------------------------------------------------------------------------------------------------

if (!function_exists('security_feed_request')) {
    /**
     * URL and headers for a provider, credential included (never logged), and the secrets the transport must protect.
     * @return array{0:string, 1:list<string>, 2:list<string>} [url, headers, secrets]
     */
    function security_feed_request(array $p): array
    {
        $url = (string)$p['source_url'];
        $headers = ['Accept: */*'];
        try {
            $cred = $p['credential_enc'] ? (string)opnmgr_decrypt($p['credential_enc']) : '';
        } catch (Throwable $e) {
            throw new RuntimeException('the stored API key cannot be decrypted (encryption key changed?)');
        }
        if ($p['auth_type'] !== 'none' && $cred === '') {
            throw new RuntimeException('this feed needs an API key; none is configured');
        }
        if ($p['auth_type'] === 'header') {
            $headers[] = $p['auth_name'] . ': ' . $cred;
        } elseif ($p['auth_type'] === 'query') {
            $url .= (str_contains($url, '?') ? '&' : '?') . rawurlencode((string)$p['auth_name']) . '=' . rawurlencode($cred);
        }
        return [$url, $headers, $p['auth_type'] !== 'none' && $cred !== '' ? [$cred] : []];
    }

    /** Remove a provider's credential (raw and URL-encoded) from any text that may be stored or shown. */
    function security_feed_redact(array $p, string $text): string
    {
        try {
            $cred = $p['credential_enc'] ? (string)opnmgr_decrypt($p['credential_enc']) : '';
        } catch (Throwable $e) {
            $cred = '';
        }
        if (strlen($cred) >= 4) {
            $text = str_replace([$cred, rawurlencode($cred), urlencode($cred)], '[redacted]', $text);
        }
        // Never keep a URL query string in an error: it may carry a credential.
        return (string)preg_replace('#(https?://[^\s?]+)\?\S*#i', '$1?[redacted]', $text);
    }

    function security_feed_active_version(int $providerId): ?array
    {
        $s = db()->prepare('SELECT * FROM security_feed_versions WHERE provider_id = ? AND status = "active" ORDER BY id DESC LIMIT 1');
        $s->execute([$providerId]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        return $r ?: null;
    }

    function security_feed_schedule_next(array $p, bool $failed): string
    {
        $every = max((int)$p['min_refresh_minutes'], (int)$p['refresh_minutes'], SECURITY_FEED_MIN_REFRESH_FLOOR);
        if ($failed) {
            $n = max(1, (int)$p['consecutive_failures'] + 1);
            $every = min($every, max((int)$p['min_refresh_minutes'], SECURITY_FEED_MIN_REFRESH_FLOOR) * (2 ** min(6, $n - 1)));
        }
        return date('Y-m-d H:i:s', time() + $every * 60);
    }

    /**
     * Refresh one provider.
     *
     * @return array{outcome:string, detail:string, version:?int}
     *   outcome: updated | unchanged | not_modified | held | rejected | failed | skipped
     */
    function security_feed_refresh(int $providerId, string $actor = 'system', bool $manual = false): array
    {
        $p = security_feed_get($providerId);
        if (!$p) {
            return ['outcome' => 'failed', 'detail' => 'unknown feed', 'version' => null];
        }
        if (!$manual && (!(int)$p['enabled'] || security_setting('security_feeds_enabled', '1') !== '1')) {
            return ['outcome' => 'skipped', 'detail' => 'feed disabled', 'version' => null];
        }
        if (in_array('geo', security_feed_types($p), true)) {
            // The country dataset is about 30 MB: it is downloaded by the scheduled job (security_geo_refresh), not inside
            // a page request. A manual refresh queues that download (3.104.1: it used to say "skipped" and do nothing).
            if ($manual && (int)$p['enabled']) {
                db()->prepare('UPDATE security_feed_providers SET next_refresh_at = NOW() WHERE id = ?')->execute([$providerId]);
                return ['outcome' => 'queued', 'detail' => 'the country dataset download is queued for the scheduled job (within 15 minutes, about 30 MB); Geographic Restrictions shows the result', 'version' => null];
            }
            if ($manual) {
                return ['outcome' => 'skipped', 'detail' => 'enable the dataset first (its CC BY 4.0 terms must be confirmed)', 'version' => null];
            }
            return ['outcome' => 'skipped', 'detail' => 'downloaded by the geolocation job, not this one', 'version' => null];
        }
        // Serialise refreshes of the same provider (cron and a manual click).
        $lock = 'opnmgr_feed_' . $providerId;
        $got = (int)db()->query('SELECT GET_LOCK(' . db()->quote($lock) . ', 0)')->fetchColumn();
        if ($got !== 1) {
            return ['outcome' => 'skipped', 'detail' => 'a refresh of this feed is already running', 'version' => null];
        }
        try {
            return security_feed_refresh_locked($p, $actor, $manual);
        } finally {
            db()->query('SELECT RELEASE_LOCK(' . db()->quote($lock) . ')');
        }
    }

    function security_feed_refresh_locked(array $p, string $actor, bool $manual): array
    {
        $id = (int)$p['id'];
        db()->prepare('UPDATE security_feed_providers SET last_attempt_at = NOW() WHERE id = ?')->execute([$id]);
        $active = security_feed_active_version($id);
        $fail = function (string $why) use ($p, $id, $actor) {
            $why = security_feed_redact($p, $why);
            db()->prepare('UPDATE security_feed_providers SET consecutive_failures = consecutive_failures + 1, last_error = ?, next_refresh_at = ? WHERE id = ?')
                ->execute([mb_substr($why, 0, 255), security_feed_schedule_next($p, true), $id]);
            security_feed_event($id, 'failed', $why, $actor);
            return ['outcome' => 'failed', 'detail' => $why, 'version' => null];
        };
        try {
            [$url, $headers, $secrets] = security_feed_request($p);
        } catch (RuntimeException $e) {
            return $fail($e->getMessage());
        }
        if ($active && !$manual) {
            if ($p['etag']) {
                $headers[] = 'If-None-Match: ' . $p['etag'];
            }
            if ($p['last_modified']) {
                $headers[] = 'If-Modified-Since: ' . $p['last_modified'];
            }
        }
        $timeout = max(10, min(300, (int)security_setting('security_feed_timeout_seconds', '60')));
        $r = security_feed_http($url, $headers, max(65536, (int)$p['max_bytes']), $timeout, false, $secrets);
        security_feed_record_quota($id, $r['headers']);
        if (!$r['ok']) {
            // Never echo the URL: a query-string credential would leak.
            return $fail($r['status'] === 429 ? 'rate limited by the provider (HTTP 429)' : ($r['error'] ?: 'HTTP ' . $r['status']));
        }
        $ok = function (string $kind, string $detail, ?int $version) use ($p, $id, $r, $actor) {
            db()->prepare('UPDATE security_feed_providers SET consecutive_failures = 0, last_error = NULL, last_success_at = NOW(),
                           next_refresh_at = ?, etag = ?, last_modified = ? WHERE id = ?')
                ->execute([security_feed_schedule_next($p, false), mb_substr((string)($r['headers']['etag'] ?? $p['etag'] ?? ''), 0, 255) ?: null,
                           mb_substr((string)($r['headers']['last-modified'] ?? $p['last_modified'] ?? ''), 0, 64) ?: null, $id]);
            security_feed_event($id, $kind, $detail, $actor);
            return ['outcome' => $kind, 'detail' => $detail, 'version' => $version];
        };
        if ($r['status'] === 304) {
            if (!$active) {
                return $fail('provider answered 304 Not Modified but no dataset is stored');
            }
            return $ok('not_modified', 'unchanged since the last download (HTTP 304)', (int)$active['version']);
        }

        $parsed = security_feed_parse((string)$p['format'], $r['body'], security_feed_types($p),
            $p['confidence_threshold'] !== null ? (int)$p['confidence_threshold'] : null, $p['list_kind'] === 'allow');
        $entries = $parsed['entries'];
        $text = security_feed_serialize($entries);
        $sha = hash('sha256', $text);
        $prev = $active ? security_feed_unserialize($active['data']) : [];
        $added = count(array_diff_key($entries, $prev));
        $removed = count(array_diff_key($prev, $entries));
        $v4 = count(array_filter(array_keys($entries), fn($e) => (bool)preg_match('#^\d+\.\d+\.\d+\.\d+/\d+$#', $e)));
        $v6 = count(array_filter(array_keys($entries), fn($e) => str_contains($e, ':') && str_contains($e, '/')));
        $malformedLimit = max(10, (int)ceil($parsed['lines'] * 0.2));
        $belowThreshold = count(array_filter($parsed['sample'], fn($s) => $s['reason'] === 'below confidence threshold'));
        $status = 'active';
        $reason = null;
        if (!$entries) {
            [$status, $reason] = ['rejected', $parsed['lines'] ? 'no usable entries (every line refused)' : 'empty response'];
        } elseif ($parsed['rejected'] - $belowThreshold > $malformedLimit && $p['confidence_threshold'] === null) {
            [$status, $reason] = ['rejected', "{$parsed['rejected']} of {$parsed['lines']} lines refused: the format may have changed"];
        } elseif (count($entries) > (int)$p['max_entries']) {
            [$status, $reason] = ['rejected', count($entries) . " entries exceed this feed's limit of {$p['max_entries']}"];
        } elseif ($active && $sha === $active['sha256']) {
            return $ok('unchanged', 'downloaded; identical to the active dataset (' . count($entries) . ' entries)', (int)$active['version']);
        } elseif ($active && $prev && (($added + $removed) * 100 / max(1, count($prev))) > (int)$p['max_change_pct']) {
            $pct = (int)round(($added + $removed) * 100 / max(1, count($prev)));
            [$status, $reason] = ['held', "{$pct}% change (+{$added} / -{$removed}) exceeds the {$p['max_change_pct']}% limit: review before use"];
        }
        if ($status === 'held') {
            // A held download does not confirm the active dataset: last_success_at, which staleness is measured from, and
            // the conditional-GET validators stay as they were for the active data. Previously a held refresh stored
            // the new ETag, so the next refresh got HTTP 304 and reported the old dataset as current ("not modified")
            // although the provider had moved on; a held feed also never became stale. The same held content is not
            // stored twice: an hourly feed would otherwise fill its version history with one held copy per hour.
            $dup = db()->prepare('SELECT version FROM security_feed_versions WHERE provider_id = ? AND status = "held" AND sha256 = ? ORDER BY id DESC LIMIT 1');
            $dup->execute([$id, $sha]);
            $dupV = $dup->fetchColumn();
            db()->prepare('UPDATE security_feed_providers SET consecutive_failures = 0, last_error = NULL, next_refresh_at = ? WHERE id = ?')
                ->execute([security_feed_schedule_next($p, false), $id]);
            if ($dupV !== false) {
                return ['outcome' => 'held', 'detail' => "identical to held version {$dupV}, still waiting for review; the previous dataset stays in use", 'version' => (int)$dupV];
            }
        }
        $versionNo = (int)db()->query('SELECT COALESCE(MAX(version), 0) + 1 FROM security_feed_versions WHERE provider_id = ' . $id)->fetchColumn();
        db()->beginTransaction();
        try {
            if ($status === 'active') {
                db()->prepare('UPDATE security_feed_versions SET status = "superseded" WHERE provider_id = ? AND status IN ("active", "held")')->execute([$id]);
            }
            db()->prepare('INSERT INTO security_feed_versions (provider_id, version, status, entry_count, ipv4_count, ipv6_count, added_count, removed_count,
                               rejected_count, rejected_sample, sha256, data, reason, fetched_at, activated_at, activated_by)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?)')
                ->execute([$id, $versionNo, $status, count($entries), $v4, $v6, $added, $removed, $parsed['rejected'],
                           json_encode($parsed['sample'], JSON_UNESCAPED_SLASHES), $sha,
                           $status === 'rejected' ? null : gzcompress($text, 6), $reason,
                           $status === 'active' ? date('Y-m-d H:i:s') : null, $status === 'active' ? $actor : null]);
            $vid = (int)db()->lastInsertId();
            if ($status === 'active') {
                db()->prepare('UPDATE security_feed_providers SET current_version_id = ? WHERE id = ?')->execute([$vid, $id]);
            }
            db()->commit();
        } catch (Throwable $e) {
            db()->rollBack();
            return $fail('could not store the dataset');
        }
        security_feed_prune($id);
        if ($status === 'rejected') {
            $res = $fail('refresh rejected: ' . $reason . ($active ? '; the previous dataset stays in use' : ''));
            security_feed_event($id, 'rejected', $reason, $actor);
            return ['outcome' => 'rejected', 'detail' => $res['detail'], 'version' => $versionNo];
        }
        if ($status === 'held') {
            $detail = $reason . '; the previous dataset stays in use';
            security_feed_event($id, 'held', $detail, $actor);
            return ['outcome' => 'held', 'detail' => $detail, 'version' => $versionNo];
        }
        return $ok('updated', "version {$versionNo}: " . count($entries) . " entries (+{$added} / -{$removed}, {$parsed['rejected']} lines refused)", $versionNo);
    }

    function security_feed_record_quota(int $id, array $h): void
    {
        $lim = $h['x-ratelimit-limit'] ?? null;
        $rem = $h['x-ratelimit-remaining'] ?? null;
        if ($lim === null && $rem === null) {
            return;
        }
        $reset = $h['x-ratelimit-reset'] ?? null;
        $resetAt = null;
        if ($reset !== null && ctype_digit((string)$reset)) {
            $n = (int)$reset;
            $resetAt = date('Y-m-d H:i:s', $n > 1000000000 ? $n : time() + $n);
        }
        db()->prepare('UPDATE security_feed_providers SET quota_limit = ?, quota_remaining = ?, quota_reset_at = ? WHERE id = ?')
            ->execute([is_numeric($lim) ? (int)$lim : null, is_numeric($rem) ? (int)$rem : null, $resetAt, $id]);
    }

    /** Keep the newest N versions; the active version is never removed. */
    function security_feed_prune(int $id): void
    {
        $keep = max(2, min(100, (int)security_setting('security_feed_versions_kept', '10')));
        $s = db()->prepare('SELECT id FROM security_feed_versions WHERE provider_id = ? AND status <> "active" ORDER BY version DESC');
        $s->execute([$id]);
        $ids = array_slice(array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN)), $keep - 1);
        if ($ids) {
            db()->prepare('DELETE FROM security_feed_versions WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')')->execute($ids);
        }
    }

    /**
     * Activate a stored version: approve a held refresh, or roll back to an earlier dataset.
     */
    function security_feed_activate_version(int $versionId, string $actor): array
    {
        $s = db()->prepare('SELECT * FROM security_feed_versions WHERE id = ?');
        $s->execute([$versionId]);
        $v = $s->fetch(PDO::FETCH_ASSOC);
        if (!$v || $v['data'] === null || $v['status'] === 'rejected') {
            return ['ok' => false, 'error' => 'that version has no usable dataset'];
        }
        if ($v['status'] === 'active') {
            return ['ok' => false, 'error' => 'that version is already active'];
        }
        $pid = (int)$v['provider_id'];
        $active = security_feed_active_version($pid);
        $kind = ($active && (int)$v['version'] < (int)$active['version']) ? 'rolled_back' : 'activated';
        db()->beginTransaction();
        db()->prepare('UPDATE security_feed_versions SET status = "superseded" WHERE provider_id = ? AND status = "active"')->execute([$pid]);
        db()->prepare('UPDATE security_feed_versions SET status = "active", activated_at = NOW(), activated_by = ?, reason = NULL WHERE id = ?')
            ->execute([$actor, $versionId]);
        db()->prepare('UPDATE security_feed_providers SET current_version_id = ? WHERE id = ?')->execute([$versionId, $pid]);
        db()->commit();
        $detail = ($kind === 'rolled_back' ? 'rolled back to' : 'activated') . " version {$v['version']} ({$v['entry_count']} entries)";
        security_feed_event($pid, $kind, $detail, $actor);
        if (function_exists('audit_log')) {
            audit_log('security.feed.' . $kind, ['object_type' => 'security_feed', 'object_id' => $pid, 'message' => $detail]);
        }
        return ['ok' => true, 'kind' => $kind, 'detail' => $detail];
    }

    function security_feed_reject_version(int $versionId, string $actor): array
    {
        $s = db()->prepare('SELECT provider_id, version, status FROM security_feed_versions WHERE id = ?');
        $s->execute([$versionId]);
        $v = $s->fetch(PDO::FETCH_ASSOC);
        if (!$v || $v['status'] !== 'held') {
            return ['ok' => false, 'error' => 'only a held version can be rejected'];
        }
        db()->prepare('UPDATE security_feed_versions SET status = "rejected", data = NULL, reason = CONCAT("rejected by ", ?) WHERE id = ?')
            ->execute([$actor, $versionId]);
        security_feed_event((int)$v['provider_id'], 'rejected', "held version {$v['version']} rejected", $actor);
        return ['ok' => true];
    }

    /** Providers due for a refresh. */
    function security_feed_due(): array
    {
        if (security_setting('security_feeds_enabled', '1') !== '1') {
            return [];
        }
        return array_map('intval', db()->query('SELECT id FROM security_feed_providers WHERE enabled = 1 AND data_types NOT LIKE "%geo%"
            AND (next_refresh_at IS NULL OR next_refresh_at <= NOW()) ORDER BY next_refresh_at')->fetchAll(PDO::FETCH_COLUMN));
    }

    /**
     * Hours without a successful refresh after which a feed is stale: its own setting, but never less than two of its
     * refresh intervals, so a weekly feed (the country dataset) is not "stale" from the fourth day of every week.
     */
    function security_feed_stale_hours(array $p): int
    {
        $every = max((int)($p['refresh_minutes'] ?? 0), (int)($p['min_refresh_minutes'] ?? 0));
        return max((int)$p['stale_after_hours'], (int)ceil($every * 2 / 60));
    }

    /**
     * For a geolocation provider: its active dataset shaped like a security_feed_versions row (entry_count = ranges),
     * and whether a downloaded dataset is held for review. Null for any other provider.
     * @return null|array{active:?array, held:bool}
     */
    function security_feed_geo_version(array $p): ?array
    {
        if (!str_contains((string)($p['data_types'] ?? ''), 'geo')) {
            return null;
        }
        try {
            $q = db()->prepare('SELECT id, version, status, ranges AS entry_count, ipv4_ranges AS ipv4_count, ipv6_ranges AS ipv6_count, fetched_at, activated_at, activated_by
                                  FROM security_geo_datasets WHERE provider_id = ? AND status IN ("active", "held") ORDER BY id DESC');
            $q->execute([(int)$p['id']]);
            $rows = $q->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            return null;   // geolocation tables absent
        }
        $active = null;
        $held = false;
        foreach ($rows as $r) {
            $active ??= $r['status'] === 'active' ? $r : null;
            $held = $held || $r['status'] === 'held';
        }
        return ['active' => $active, 'held' => $held];
    }

    /**
     * Health of a provider for display.
     * @return array{state:string, label:string}  state: disabled|never|ok|failing|stale|failed|held
     */
    function security_feed_health(array $p, ?array $active = null, bool $held = false): array
    {
        if (!(int)$p['enabled']) {
            return ['state' => 'disabled', 'label' => 'Disabled'];
        }
        // The country dataset is versioned in security_geo_datasets, not security_feed_versions (3.130.1: it showed as
        // "Not downloaded yet" everywhere although a dataset was active).
        if ($active === null && ($geo = security_feed_geo_version($p)) !== null) {
            $active = $geo['active'];
            $held = $held || $geo['held'];
        }
        if ($held) {
            return ['state' => 'held', 'label' => 'Update held for review'];
        }
        $stale = $p['last_success_at'] && strtotime($p['last_success_at']) < time() - security_feed_stale_hours($p) * 3600;
        if (!$active) {
            return (int)$p['consecutive_failures'] > 0 ? ['state' => 'failed', 'label' => 'Failed, no dataset'] : ['state' => 'never', 'label' => 'Not downloaded yet'];
        }
        if ($stale) {
            return ['state' => 'stale', 'label' => $p['stale_action'] === 'suspend' ? 'Stale: suspended' : 'Stale: last-known-good in use'];
        }
        if ((int)$p['consecutive_failures'] > 0) {
            return ['state' => 'failing', 'label' => 'Failing: last-known-good in use'];
        }
        return ['state' => 'ok', 'label' => 'Healthy'];
    }

    /**
     * The dataset enforcement should use, or [] with a reason (disabled, never downloaded, stale and suspended).
     * @return array{entries:array<string,int|null>, version:?int, reason:string}
     */
    function security_feed_effective(array $p): array
    {
        if (!(int)$p['enabled']) {
            return ['entries' => [], 'version' => null, 'reason' => 'feed disabled'];
        }
        $active = security_feed_active_version((int)$p['id']);
        if (!$active) {
            return ['entries' => [], 'version' => null, 'reason' => 'no dataset downloaded yet'];
        }
        $stale = $p['last_success_at'] && strtotime($p['last_success_at']) < time() - security_feed_stale_hours($p) * 3600;
        if ($stale && $p['stale_action'] === 'suspend') {
            return ['entries' => [], 'version' => (int)$active['version'], 'reason' => 'stale: suspended until a refresh succeeds'];
        }
        return ['entries' => security_feed_unserialize($active['data']), 'version' => (int)$active['version'], 'reason' => ''];
    }

    /**
     * Test connection without storing anything: fetch at most 256 KiB, parse it, report.
     */
    function security_feed_test(int $providerId, string $actor): array
    {
        $p = security_feed_get($providerId);
        if (!$p) {
            return ['ok' => false, 'detail' => 'unknown feed'];
        }
        try {
            [$url, $headers, $secrets] = security_feed_request($p);
        } catch (RuntimeException $e) {
            return ['ok' => false, 'detail' => $e->getMessage()];
        }
        // Monthly datasets (DB-IP: ".../dbip-country-lite-{YYYY-MM}.csv.gz"): test this month's file, or last month's while the
        // new one is not published yet. Requesting the template itself returned HTTP 404 (3.101.3).
        $month = null;
        if (str_contains($url, '{YYYY-MM}')) {
            foreach ([date('Y-m'), date('Y-m', strtotime('first day of last month'))] as $m) {
                $month = $m;
                $r = security_feed_http(str_replace('{YYYY-MM}', $m, $url), $headers, 65536, 30, true, $secrets);
                if ($r['ok'] || $r['status'] !== 404) { break; }
            }
        } else {
            $r = security_feed_http($url, $headers, 262144, 30, true, $secrets);
        }
        security_feed_record_quota($providerId, $r['headers']);
        if (!$r['ok']) {
            $why = $r['status'] === 429 ? 'rate limited (HTTP 429)' : (trim((string)$r['error']) !== '' ? $r['error'] : ($r['status'] ? 'HTTP ' . $r['status'] : 'no response (DNS, connection or TLS failure)'));
            $d = security_feed_redact($p, $why) ?: 'request failed';
            security_feed_event($providerId, 'tested', 'test failed: ' . $d, $actor);
            return ['ok' => false, 'detail' => $d];
        }
        if (in_array('geo', security_feed_types($p), true)) {
            // A compressed geolocation database cannot be parsed from its first bytes; reaching it is the test. It is downloaded,
            // checked and loaded in full by Geographic Restrictions.
            $d = 'reachable; the ' . ($month ?? 'current') . ' dataset is published (' . strlen($r['body']) . ' bytes read). '
               . 'It is downloaded and loaded on Geographic Restrictions.';
            security_feed_event($providerId, 'tested', $d, $actor);
            return ['ok' => true, 'detail' => $d, 'sample' => []];
        }
        $parsed = security_feed_parse((string)$p['format'], $r['body'], security_feed_types($p), null, $p['list_kind'] === 'allow');
        $d = 'reachable; ' . count($parsed['entries']) . ' usable entries and ' . $parsed['rejected'] . ' refused lines in the first '
            . ($r['truncated'] ? '256 KiB' : strlen($r['body']) . ' bytes');
        security_feed_event($providerId, 'tested', $d, $actor);
        return ['ok' => count($parsed['entries']) > 0, 'detail' => $d, 'sample' => array_slice($parsed['sample'], 0, 5)];
    }
}

// --- provider administration ----------------------------------------------------------------------------------

if (!function_exists('security_feed_save_custom')) {
    /**
     * Create or update an administrator-defined feed.
     * @return array{ok:bool, id?:int, error?:string}
     */
    function security_feed_save_custom(array $in, string $actor, ?int $id = null): array
    {
        $name = trim((string)($in['name'] ?? ''));
        $url = trim((string)($in['source_url'] ?? ''));
        $format = (string)($in['format'] ?? 'plain');
        $types = array_values(array_intersect(['ipv4', 'ipv6', 'domain', 'url'], (array)($in['data_types'] ?? [])));
        $category = (string)($in['category'] ?? 'custom');
        $kind = ($in['list_kind'] ?? 'block') === 'allow' ? 'allow' : 'block';
        $customer = isset($in['customer_id']) && (int)$in['customer_id'] > 0 ? (int)$in['customer_id'] : null;
        if ($name === '' || mb_strlen($name) > 120) {
            return ['ok' => false, 'error' => 'a name of up to 120 characters is required'];
        }
        if (!isset(SECURITY_FEED_FORMATS[$format]) || $format === 'abuseipdb_json') {
            return ['ok' => false, 'error' => 'unsupported format'];
        }
        if (!$types) {
            return ['ok' => false, 'error' => 'select at least one data type'];
        }
        if (($format === 'domain_list') !== ($types === ['domain']) || ($format === 'url_list') !== ($types === ['url'])) {
            return ['ok' => false, 'error' => 'domain and URL feeds need the matching format and a single data type'];
        }
        if (!isset(SECURITY_FEED_CATEGORIES[$category]) || $category === 'geo') {
            return ['ok' => false, 'error' => 'unknown category'];
        }
        [$parts, $err] = integration_validate_url($url, false);
        if (!$parts || $parts['scheme'] !== 'https') {
            return ['ok' => false, 'error' => $err ?: 'feed URLs must use https'];
        }
        if (strlen($url) > 500) {
            return ['ok' => false, 'error' => 'URL too long'];
        }
        if ($customer !== null && function_exists('scope_can_customer') && !scope_can_customer($customer)) {
            return ['ok' => false, 'error' => 'customer outside your scope'];
        }
        $refresh = max(SECURITY_FEED_MIN_REFRESH_FLOOR, min(10080, (int)($in['refresh_minutes'] ?? 1440)));
        $row = [$name, mb_substr(trim((string)($in['description'] ?? '')), 0, 500), $customer, $kind, $category,
                in_array($in['risk'] ?? '', ['high', 'medium', 'low'], true) ? $in['risk'] : 'medium', implode(',', $types), $format, $url, $refresh];
        if ($id === null) {
            $slug = 'custom-' . bin2hex(random_bytes(5));
            db()->prepare('INSERT INTO security_feed_providers (name, description, customer_id, list_kind, category, risk, data_types, format, source_url,
                               refresh_minutes, slug, builtin, commercial_use, redistribution, license_name, created_by)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, "own_terms", "own_terms", "Administrator-provided", ?)')
                ->execute([...$row, $slug, $actor]);
            $id = (int)db()->lastInsertId();
            audit_log('security.feed.created', ['object_type' => 'security_feed', 'object_id' => $id, 'customer_id' => $customer, 'message' => "custom feed {$name} added"]);
        } else {
            $p = security_feed_get($id);
            if (!$p || (int)$p['builtin']) {
                return ['ok' => false, 'error' => 'only custom feeds can be edited this way'];
            }
            db()->prepare('UPDATE security_feed_providers SET name = ?, description = ?, customer_id = ?, list_kind = ?, category = ?, risk = ?,
                               data_types = ?, format = ?, source_url = ?, refresh_minutes = ?, etag = NULL, last_modified = NULL WHERE id = ?')
                ->execute([...$row, $id]);
            audit_log('security.feed.updated', ['object_type' => 'security_feed', 'object_id' => $id, 'message' => "custom feed {$name} updated"]);
        }
        return ['ok' => true, 'id' => $id];
    }

    /**
     * Settings any feed has: enable (needs the administrator to confirm the terms permit this use), refresh,
     * thresholds, stale handling.
     */
    function security_feed_update_settings(int $id, array $in, string $actor): array
    {
        $p = security_feed_get($id);
        if (!$p) {
            return ['ok' => false, 'error' => 'unknown feed'];
        }
        $enable = !empty($in['enabled']);
        if ($enable && !(int)$p['enabled'] && empty($in['license_ack']) && !$p['license_acknowledged_at']) {
            return ['ok' => false, 'error' => "confirm that this feed's terms permit your use before enabling it"];
        }
        // 3.104.1: enabling the geolocation dataset here works as on Geographic Restrictions (it used to be refused with
        // a pointer to that page): the scheduled job downloads it, and that page loads and activates it.
        $geo = in_array('geo', security_feed_types($p), true);
        $refresh = max((int)$p['min_refresh_minutes'], SECURITY_FEED_MIN_REFRESH_FLOOR, min(10080, (int)($in['refresh_minutes'] ?? $p['refresh_minutes'])));
        $thr = ($in['confidence_threshold'] ?? '') === '' ? null : max(0, min(100, (int)$in['confidence_threshold']));
        $chg = max(5, min(100, (int)($in['max_change_pct'] ?? $p['max_change_pct'])));
        $staleH = max(1, min(720, (int)($in['stale_after_hours'] ?? $p['stale_after_hours'])));
        $staleA = ($in['stale_action'] ?? $p['stale_action']) === 'suspend' ? 'suspend' : 'keep';
        $maxE = max(10, min(2000000, (int)($in['max_entries'] ?? $p['max_entries'])));
        $ack = ($enable && !empty($in['license_ack']) && !$p['license_acknowledged_at']);
        db()->prepare('UPDATE security_feed_providers SET enabled = ?, refresh_minutes = ?, confidence_threshold = ?, max_change_pct = ?,
                           stale_after_hours = ?, stale_action = ?, max_entries = ?,
                           next_refresh_at = IF(? = 1 AND enabled = 0, NOW(), next_refresh_at),
                           license_acknowledged_by = IF(?, ?, license_acknowledged_by), license_acknowledged_at = IF(?, NOW(), license_acknowledged_at)
                       WHERE id = ?')
            ->execute([$enable ? 1 : 0, $refresh, $thr, $chg, $staleH, $staleA, $maxE, $enable ? 1 : 0, $ack ? 1 : 0, $actor, $ack ? 1 : 0, $id]);
        audit_log('security.feed.settings', ['object_type' => 'security_feed', 'object_id' => $id,
            'message' => "{$p['name']}: " . ($enable ? 'enabled' : 'disabled') . ", every {$refresh} min",
            'metadata' => ['confidence_threshold' => $thr, 'max_change_pct' => $chg, 'stale_action' => $staleA, 'license_acknowledged' => $ack]]);
        if ($geo && $enable && !(int)$p['enabled']) {
            return ['ok' => true, 'message' => 'Enabled. The scheduled job downloads the country dataset within 15 minutes (about 30 MB); Geographic Restrictions then shows it and its version.'];
        }
        return ['ok' => true];
    }

    function security_feed_set_credential(int $id, string $secret, string $actor): array
    {
        $p = security_feed_get($id);
        if (!$p || $p['auth_type'] === 'none') {
            return ['ok' => false, 'error' => 'this feed does not take a credential'];
        }
        $secret = trim($secret);
        if ($secret !== '' && (strlen($secret) > 512 || preg_match('/[\x00-\x1f\x7f]/', $secret))) {
            return ['ok' => false, 'error' => 'invalid API key'];
        }
        try {
            $enc = $secret === '' ? null : opnmgr_encrypt($secret);
        } catch (Throwable $e) {
            $enc = null;
        }
        if ($secret !== '' && !$enc) {
            return ['ok' => false, 'error' => 'encryption is not configured; the key was not stored'];
        }
        db()->prepare('UPDATE security_feed_providers SET credential_enc = ?, consecutive_failures = 0, last_error = NULL WHERE id = ?')->execute([$enc, $id]);
        audit_log('security.feed.credential', ['object_type' => 'security_feed', 'object_id' => $id,
            'message' => "{$p['name']}: API key " . ($secret === '' ? 'removed' : 'set')]);
        return ['ok' => true];
    }
}

// --- manual lists ----------------------------------------------------------------------------------------------

if (!function_exists('security_manual_add')) {
    function security_manual_add(string $kind, string $value, string $reason, ?int $customerId, ?string $ticket, ?string $expiresAt, string $actor): array
    {
        $kind = $kind === 'allow' ? 'allow' : 'block';
        $n = security_net_normalize($value, $kind === 'allow');
        if (!$n['ok']) {
            return ['ok' => false, 'error' => $n['reason']];
        }
        $reason = trim($reason);
        if ($reason === '' || mb_strlen($reason) > 255) {
            return ['ok' => false, 'error' => 'a reason is required'];
        }
        if ($customerId !== null && function_exists('scope_can_customer') && !scope_can_customer($customerId)) {
            return ['ok' => false, 'error' => 'customer outside your scope'];
        }
        if ($customerId === null && function_exists('scope_customer_ids') && scope_customer_ids() !== null) {
            return ['ok' => false, 'error' => 'a customer-scoped user can only add entries for a customer'];
        }
        $exp = null;
        if ($expiresAt !== null && $expiresAt !== '') {
            $ts = strtotime($expiresAt);
            if (!$ts || $ts <= time()) {
                return ['ok' => false, 'error' => 'expiry must be in the future'];
            }
            $exp = date('Y-m-d H:i:s', $ts);
        }
        $dup = db()->prepare('SELECT id FROM security_manual_entries WHERE list_kind = ? AND value = ? AND customer_id <=> ? AND revoked_at IS NULL
                              AND (expires_at IS NULL OR expires_at > NOW())');
        $dup->execute([$kind, $n['value'], $customerId]);
        if ($dup->fetchColumn()) {
            return ['ok' => false, 'error' => "{$n['value']} is already on this list"];
        }
        $ticket = $ticket !== null ? mb_substr(trim($ticket), 0, 64) : null;
        db()->prepare('INSERT INTO security_manual_entries (list_kind, customer_id, value, family, reason, ticket, expires_at, created_by, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW())')
            ->execute([$kind, $customerId, $n['value'], $n['family'], $reason, $ticket ?: null, $exp, $actor]);
        $id = (int)db()->lastInsertId();
        audit_log("security.manual.{$kind}", ['object_type' => 'security_manual_entry', 'object_id' => $id, 'customer_id' => $customerId,
            'message' => "{$n['value']} added to the manual {$kind} list: {$reason}", 'metadata' => ['expires_at' => $exp, 'ticket' => $ticket]]);
        return ['ok' => true, 'id' => $id, 'value' => $n['value']];
    }

    function security_manual_revoke(int $id, string $actor): array
    {
        $s = db()->prepare('SELECT * FROM security_manual_entries WHERE id = ? AND revoked_at IS NULL');
        $s->execute([$id]);
        $e = $s->fetch(PDO::FETCH_ASSOC);
        if (!$e) {
            return ['ok' => false, 'error' => 'entry not found or already removed'];
        }
        if ($e['customer_id'] !== null && function_exists('scope_can_customer') && !scope_can_customer((int)$e['customer_id'])) {
            return ['ok' => false, 'error' => 'customer outside your scope'];
        }
        if ($e['customer_id'] === null && function_exists('scope_customer_ids') && scope_customer_ids() !== null) {
            return ['ok' => false, 'error' => 'a customer-scoped user cannot remove a global entry'];
        }
        db()->prepare('UPDATE security_manual_entries SET revoked_at = NOW(), revoked_by = ? WHERE id = ?')->execute([$actor, $id]);
        audit_log("security.manual.revoke", ['object_type' => 'security_manual_entry', 'object_id' => $id, 'customer_id' => $e['customer_id'],
            'message' => "{$e['value']} removed from the manual {$e['list_kind']} list"]);
        return ['ok' => true];
    }

    /** Active manual entries visible to the current user. */
    function security_manual_active(?string $kind = null): array
    {
        // Global entries are visible to everyone; customer entries only within the user's scope.
        [$w, $params] = function_exists('scope_sql') ? scope_sql('m.customer_id') : ['1=1', []];
        $sql = 'SELECT m.*, c.name AS customer_name FROM security_manual_entries m LEFT JOIN customers c ON c.id = m.customer_id
                WHERE m.revoked_at IS NULL AND (m.expires_at IS NULL OR m.expires_at > NOW())
                AND (m.customer_id IS NULL OR ' . $w . ')';
        if ($kind !== null) {
            $sql .= ' AND m.list_kind = ?';
            $params[] = $kind;
        }
        $s = db()->prepare($sql . ' ORDER BY m.created_at DESC');
        $s->execute($params);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

// --- lookup / block explanation ---------------------------------------------------------------------------------

if (!function_exists('security_lookup')) {
    /**
     * Explain an address or network: which feeds list it (with confidence and first/last seen across the retained
     * versions), which manual block or allow entries match, and which enforcement applies.
     *
     * @return array{query:string, valid:bool, special:?string, feeds:array, manual:array, allow:array, enforcement:array}
     */
    function security_lookup(string $input): array
    {
        $q = security_net_parse_lookup($input);
        $out = ['query' => $q ?? trim($input), 'valid' => $q !== null, 'special' => null, 'feeds' => [], 'manual' => [], 'allow' => [], 'enforcement' => []];
        if ($q === null) {
            return $out;
        }
        $pub = security_net_normalize($q, false);
        if (!$pub['ok'] && str_starts_with($pub['reason'], 'special-use')) {
            $out['special'] = substr($pub['reason'], strlen('special-use range: '));
        }
        $scoped = function_exists('scope_customer_ids') ? scope_customer_ids() : null;
        foreach (db()->query('SELECT * FROM security_feed_providers ORDER BY name')->fetchAll(PDO::FETCH_ASSOC) as $p) {
            if ($p['customer_id'] !== null && $scoped !== null && !in_array((int)$p['customer_id'], $scoped, true)) {
                continue;
            }
            $types = security_feed_types($p);
            if (!array_intersect(['ipv4', 'ipv6'], $types)) {
                continue;
            }
            $vs = db()->prepare('SELECT id, version, status, data, fetched_at, activated_at FROM security_feed_versions
                                 WHERE provider_id = ? AND data IS NOT NULL ORDER BY version');
            $vs->execute([(int)$p['id']]);
            $first = $last = null;
            $inActive = false;
            $matches = [];
            $conf = null;
            foreach ($vs->fetchAll(PDO::FETCH_ASSOC) as $v) {
                $hit = [];
                foreach (security_feed_unserialize($v['data']) as $entry => $c) {
                    if (security_net_contains($entry, $q) || security_net_contains($q, $entry)) {
                        $hit[$entry] = $c;
                    }
                }
                if (!$hit) {
                    continue;
                }
                $first ??= $v['fetched_at'];
                $last = $v['fetched_at'];
                if ($v['status'] === 'active') {
                    $inActive = true;
                    $matches = $hit;
                    $vals = array_filter($hit, fn($c) => $c !== null);
                    $conf = $vals ? max($vals) : null;
                }
            }
            if ($first === null) {
                continue;
            }
            $eff = security_feed_effective($p);
            $out['feeds'][] = [
                'provider_id' => (int)$p['id'], 'name' => $p['name'], 'category' => $p['category'], 'list_kind' => $p['list_kind'],
                'customer_id' => $p['customer_id'] !== null ? (int)$p['customer_id'] : null, 'in_active' => $inActive,
                'entries' => array_keys($matches), 'confidence' => $conf, 'first_seen' => $first, 'last_seen' => $last,
                'in_use' => $inActive && $eff['reason'] === '', 'not_in_use_reason' => $inActive ? $eff['reason'] : 'listed only in earlier versions',
                'threshold' => $p['confidence_threshold'] !== null ? (int)$p['confidence_threshold'] : null,
            ];
        }
        foreach (security_manual_active() as $m) {
            if (security_net_contains($m['value'], $q) || security_net_contains($q, $m['value'])) {
                $out[$m['list_kind'] === 'allow' ? 'allow' : 'manual'][] = $m;
            }
        }
        if (function_exists('security_lookup_enforcement')) {
            $out['enforcement'] = security_lookup_enforcement($q, $out);
        }
        return $out;
    }
}

// --- built-in catalog ------------------------------------------------------------------------------------------

if (!function_exists('security_feed_builtin_catalog')) {
    /**
     * Built-in feeds, all shipped DISABLED. Licensing fields record what the provider's own pages said when checked
     * (2026-12-12); they are information, not legal advice, and an administrator confirms the terms permit their
     * use before a feed can be enabled. `redistribution` is about a central server re-serving the data to many
     * customers' firewalls: where it is not clearly allowed, enforcement must fetch directly or use the customer's
     * own credentials (see docs/SECURITY_CENTER.md).
     */
    function security_feed_builtin_catalog(): array
    {
        return [
            'spamhaus-drop-v4' => [
                'name' => 'Spamhaus DROP (IPv4)', 'category' => 'reputation', 'risk' => 'high', 'data_types' => 'ipv4', 'format' => 'spamhaus_json',
                'source_url' => 'https://www.spamhaus.org/drop/drop_v4.json', 'refresh_minutes' => 720, 'min_refresh_minutes' => 60,
                'description' => 'Netblocks hijacked or leased by professional spam and cyber-crime operations ("Do Not Route Or Peer"). EDROP was merged into DROP in April 2024. Re-evaluated daily.',
                'license_name' => 'Spamhaus DROP terms', 'license_url' => 'https://www.spamhaus.org/drop/terms/',
                'commercial_use' => 'allowed', 'redistribution' => 'unclear',
                'attribution' => 'Credit The Spamhaus Project when used in a product; keep the date and copyright text with the data; do not use the Spamhaus name in marketing. Fetch at most hourly.',
            ],
            'spamhaus-drop-v6' => [
                'name' => 'Spamhaus DROP (IPv6)', 'category' => 'reputation', 'risk' => 'high', 'data_types' => 'ipv6', 'format' => 'spamhaus_json',
                'source_url' => 'https://www.spamhaus.org/drop/drop_v6.json', 'refresh_minutes' => 720, 'min_refresh_minutes' => 60,
                'description' => 'IPv6 netblocks of the Spamhaus DROP list.',
                'license_name' => 'Spamhaus DROP terms', 'license_url' => 'https://www.spamhaus.org/drop/terms/',
                'commercial_use' => 'allowed', 'redistribution' => 'unclear',
                'attribution' => 'Credit The Spamhaus Project when used in a product; keep the date and copyright text with the data. Fetch at most hourly.',
            ],
            'feodo-recommended' => [
                'name' => 'abuse.ch Feodo Tracker (recommended)', 'category' => 'c2', 'risk' => 'high', 'data_types' => 'ipv4', 'format' => 'plain',
                'source_url' => 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', 'refresh_minutes' => 60, 'min_refresh_minutes' => 15,
                'description' => 'Botnet command-and-control servers (Dridex, Emotet, QakBot and similar). In December 2026 the provider reports its datasets as currently empty; an empty download is refused and never replaces a working dataset.',
                'license_name' => 'abuse.ch terms of use (CC0 for Feodo Tracker)', 'license_url' => 'https://abuse.ch/terms-of-use/',
                'commercial_use' => 'allowed', 'redistribution' => 'allowed', 'attribution' => '',
            ],
            'tor-exit' => [
                'name' => 'Tor exit nodes', 'category' => 'anonymity', 'risk' => 'low', 'data_types' => 'ipv4', 'format' => 'plain',
                'source_url' => 'https://check.torproject.org/torbulkexitlist', 'refresh_minutes' => 60, 'min_refresh_minutes' => 40,
                'description' => 'Current Tor exit relays. Blocking them blocks anonymity-network users, not necessarily attackers: use only where that is a business decision.',
                'license_name' => 'Tor Metrics data: CC0', 'license_url' => 'https://metrics.torproject.org/collector.html',
                'commercial_use' => 'allowed', 'redistribution' => 'allowed', 'attribution' => '',
            ],
            'dshield-block' => [
                'name' => 'DShield top attackers', 'category' => 'abuse', 'risk' => 'medium', 'data_types' => 'ipv4', 'format' => 'dshield',
                'source_url' => 'https://feeds.dshield.org/block.txt', 'refresh_minutes' => 1440, 'min_refresh_minutes' => 60,
                'description' => 'The 20 /24 networks with the most attacks reported to SANS ISC over the last three days.',
                'license_name' => 'CC BY-NC-SA (SANS ISC)', 'license_url' => 'https://isc.sans.edu/api/',
                'commercial_use' => 'unclear', 'redistribution' => 'not_allowed',
                'attribution' => 'SANS ISC: "ok to use this data for commercial purposes, for example to protect your own company\'s network"; "Do not resell the data".',
            ],
            'et-compromised' => [
                'name' => 'Proofpoint ET Open compromised hosts', 'category' => 'reputation', 'risk' => 'medium', 'data_types' => 'ipv4', 'format' => 'plain',
                'source_url' => 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'refresh_minutes' => 1440, 'min_refresh_minutes' => 60,
                'description' => 'Known compromised hosts from the Emerging Threats open ruleset. Proofpoint asks for at most one download per hour.',
                'license_name' => 'No licence stated on the file', 'license_url' => 'https://rules.emergingthreats.net/OPEN_download_instructions.html',
                'commercial_use' => 'unclear', 'redistribution' => 'unclear', 'attribution' => '',
            ],
            'firehol-level1' => [
                'name' => 'FireHOL level 1', 'category' => 'reputation', 'risk' => 'medium', 'data_types' => 'ipv4', 'format' => 'plain',
                'source_url' => 'https://iplists.firehol.org/files/firehol_level1.netset', 'refresh_minutes' => 1440, 'min_refresh_minutes' => 60,
                'description' => 'An aggregate of DShield, Feodo, Spamhaus DROP and bogons. Bogon and private ranges in it are refused by OPNManager\'s screening. Inherits the terms of its sources.',
                'license_name' => 'Lists are the property of their maintainers', 'license_url' => 'https://iplists.firehol.org/',
                'commercial_use' => 'unclear', 'redistribution' => 'unclear', 'attribution' => 'Inherits DShield (non-commercial, ShareAlike) and Spamhaus terms.',
            ],
            'dbip-country-lite' => [
                'name' => 'DB-IP IP to Country Lite', 'category' => 'geo', 'risk' => 'low', 'data_types' => 'geo', 'format' => 'dbip_country_csv',
                'source_url' => 'https://download.db-ip.com/free/dbip-country-lite-{YYYY-MM}.csv.gz', 'refresh_minutes' => 10080, 'min_refresh_minutes' => 1440,
                'max_bytes' => 67108864,
                'description' => 'Country of every IPv4 and IPv6 range, updated monthly (about 700,000 ranges). Used by Geographic Restrictions; managed on that page.',
                'license_name' => 'Creative Commons Attribution 4.0 (CC BY 4.0)', 'license_url' => 'https://db-ip.com/db/download/ip-to-country-lite',
                'commercial_use' => 'allowed', 'redistribution' => 'allowed',
                'attribution' => 'Attribution required: "IP Geolocation by DB-IP" with a link to https://db-ip.com on pages that display or use the data.',
            ],
            // Evaluated 2026-12-15 for GitHub issue 102 (docs/feeds/NETAPI_EVALUATION.md). The list holds only addresses seen in
            // the last 48 hours, so its defaults differ: refreshed hourly (the provider regenerates it hourly and answers
            // conditional requests with 304), and stale after 24 hours without a successful download, when the data stops
            // being used instead of blocking addresses that may have been reassigned since.
            'netapi-compromised-ips' => [
                'name' => 'NetAPI compromised IPs (48 hours)', 'category' => 'abuse', 'risk' => 'medium', 'data_types' => 'ipv4', 'format' => 'plain',
                'source_url' => 'https://netapi.com/api2/netapi-compromised-ips.txt', 'refresh_minutes' => 60, 'min_refresh_minutes' => 60,
                'max_entries' => 200000, 'max_change_pct' => 50, 'stale_after_hours' => 24, 'stale_action' => 'suspend',
                'description' => 'IPv4 addresses that attacked the honeypot sensors of NetAPI (CodeRockers LTD, Cyprus) in the last 48 hours: password guessing, exploits, malware downloads. About 36,000 single addresses; regenerated hourly. Single observations are included (about 40% were seen by one sensor only), and many entries are cloud or residential addresses that change hands, so the data stops being used when it is more than 24 hours old. Removal requests: https://netapi.com/compromised-ips/removal/',
                'license_name' => 'Creative Commons Attribution 4.0 (CC BY 4.0), NetAPI', 'license_url' => 'https://netapi.com/compromised-ips/',
                'commercial_use' => 'allowed', 'redistribution' => 'allowed',
                'attribution' => 'Attribution required: credit NetAPI with an active link to https://netapi.com/compromised-ips/ wherever the data is shown or shared (OPNManager credits it in docs/SECURITY_CENTER.md and links it from this feed). No warranty of accuracy.',
            ],
            'abuseipdb-blacklist' => [
                'name' => 'AbuseIPDB blacklist', 'category' => 'abuse', 'risk' => 'medium', 'data_types' => 'ipv4,ipv6', 'format' => 'abuseipdb_json',
                'source_url' => 'https://api.abuseipdb.com/api/v2/blacklist', 'refresh_minutes' => 1440, 'min_refresh_minutes' => 288,
                'auth_type' => 'header', 'auth_name' => 'Key',
                'description' => 'Most-reported abusive addresses with a confidence score. Needs an API key. The free plan allows 5 downloads a day and is not for commercial use; confidence below 100 needs a paid plan.',
                'license_name' => 'AbuseIPDB terms', 'license_url' => 'https://www.abuseipdb.com/legal',
                'commercial_use' => 'own_terms', 'redistribution' => 'not_allowed',
                'attribution' => 'Commercial use needs a paid plan; an account may only be used within one organisation; no republishing or reselling.',
            ],
        ];
    }

    /**
     * Insert missing built-ins and refresh their descriptive fields; never touches enabled, credentials or thresholds.
     *
     * A catalog entry may give its own safety defaults (max_entries, max_change_pct, stale_after_hours, stale_action)
     * where the column defaults do not suit the feed, for example a list that only covers the last 48 hours. They are
     * applied when the feed is first inserted and never afterwards, so an administrator's later choice is kept.
     */
    function security_feed_sync_builtins(): void
    {
        $ins = db()->prepare('INSERT INTO security_feed_providers (slug, builtin, name, description, category, risk, data_types, format, source_url,
                                  refresh_minutes, min_refresh_minutes, auth_type, auth_name, license_name, license_url, commercial_use, redistribution, attribution, max_bytes,
                                  max_entries, max_change_pct, stale_after_hours, stale_action)
                              VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                                  COALESCE(?, DEFAULT(max_entries)), COALESCE(?, DEFAULT(max_change_pct)), COALESCE(?, DEFAULT(stale_after_hours)), COALESCE(?, DEFAULT(stale_action)))
                              ON DUPLICATE KEY UPDATE name = VALUES(name), description = VALUES(description), category = VALUES(category), risk = VALUES(risk),
                                  data_types = VALUES(data_types), format = VALUES(format), source_url = VALUES(source_url),
                                  min_refresh_minutes = VALUES(min_refresh_minutes), refresh_minutes = GREATEST(refresh_minutes, VALUES(min_refresh_minutes)),
                                  auth_type = VALUES(auth_type), auth_name = VALUES(auth_name), license_name = VALUES(license_name), license_url = VALUES(license_url),
                                  commercial_use = VALUES(commercial_use), redistribution = VALUES(redistribution), attribution = VALUES(attribution),
                                  max_bytes = VALUES(max_bytes)');
        foreach (security_feed_builtin_catalog() as $slug => $f) {
            $ins->execute([$slug, $f['name'], $f['description'], $f['category'], $f['risk'], $f['data_types'], $f['format'], $f['source_url'],
                           $f['refresh_minutes'], $f['min_refresh_minutes'], $f['auth_type'] ?? 'none', $f['auth_name'] ?? '',
                           $f['license_name'], $f['license_url'], $f['commercial_use'], $f['redistribution'], $f['attribution'], $f['max_bytes'] ?? 16777216,
                           $f['max_entries'] ?? null, $f['max_change_pct'] ?? null, $f['stale_after_hours'] ?? null, $f['stale_action'] ?? null]);
        }
    }
}
