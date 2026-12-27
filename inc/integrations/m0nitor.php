<?php
/**
 * m0nitor connector: findings from a self-hosted m0nitor (github.com/agit8or1/m0nitor) become OPNManager incidents on
 * the managed firewall they belong to, and the firewall page links to that firewall's view in m0nitor.
 *
 * Built only on what m0nitor actually offers (checked against its source, app/netmon/notify.py):
 *   - its "Generic webhook (JSON, HMAC-signed)" notification channel POSTs json.dumps(msg) with
 *       Content-Type: application/json
 *       X-Netmon-Signature: sha256=<hex HMAC-SHA256(secret, raw body)>   (when the channel has a secret)
 *       Authorization: <value>                                             (when the channel has one)
 *     msg is one of
 *       finding   {title:"[HIGH] ...", severity, text, link:".../netmon/alert/<id>", id, rule, asset, confidence, test:false}
 *       recovery  {title:"[RECOVERED] ...", severity:"info", text, link, id, test:false}   (health findings that cleared)
 *       test      {title:"[TEST] ...", severity:"info", text, link, test:true}           (no id)
 *       summary   {title:"netmon daily summary", ..., test:false}                         (no id)
 *   - GET /netmon/healthz (no authentication): {"detector_ok":bool, "last_run", "version", "loops"}, 503 when stale.
 *   - Site scoping by query parameter: /netmon/?site=<site id>.
 *
 * Not offered by m0nitor, so not built here: an API to register firewalls or push inventory (its sites live in its own
 * database, edited in its UI; "import firewalls and sites from an OPNsense fleet manager" is a future item on its
 * roadmap), API tokens, and any timestamp or nonce in the signed webhook. Without a signed timestamp there is no
 * freshness window; replays are handled by (1) recording every accepted signature (an identical body is a no-op) and
 * (2) a permanent per-finding record, so a re-sent finding never reopens a resolved incident.
 *
 * @since roadmap integ.m0nitor
 */

require_once __DIR__ . '/destinations.php';
require_once __DIR__ . '/inbound.php';

const M0NITOR_MAX_BODY = 65536;
const M0NITOR_ALERT_TYPE = 'm0nitor.finding';
/** m0nitor severity -> incident severity (OPNManager has three levels). */
const M0NITOR_SEVERITY = ['info' => 'info', 'low' => 'info', 'medium' => 'warning', 'high' => 'critical', 'critical' => 'critical'];

if (!function_exists('m0nitor_base_url')) {
    /** The destination's m0nitor URL without a trailing slash, or '' when unset or unusable. */
    function m0nitor_base_url(array $config): string {
        $u = rtrim(trim((string)($config['base_url'] ?? '')), '/');
        if ($u === '') { return ''; }
        [$p] = integration_validate_url($u, true);
        if (!$p || isset($p['query']) || isset($p['fragment'])) { return ''; }
        return $u;
    }
}

if (!function_exists('m0nitor_health_check')) {
    /**
     * GET <base>/netmon/healthz through the integrations HTTP client (SSRF checks, DNS pinning, no redirects).
     * @return array connector result (integration_result shape) plus 'version' when known
     */
    function m0nitor_health_check(array $dest): array {
        $base = m0nitor_base_url($dest['config'] ?? []);
        if ($base === '') { return integration_result('permanent', ['error' => 'no m0nitor URL configured']); }
        $resp = integration_http_request($base . '/netmon/healthz', [
            'method' => 'GET', 'headers' => ['Accept: application/json'], 'body' => null,
            'timeout' => (int)($dest['timeout_seconds'] ?? 10), 'allow_internal' => !empty($dest['allow_internal']), 'max_bytes' => 8192,
        ]);
        $j = json_decode((string)$resp['body'], true);
        $version = is_array($j) && is_scalar($j['version'] ?? null) ? integration_clean_text((string)$j['version'], 40) : '';
        if ($resp['status'] === 503 && is_array($j) && array_key_exists('detector_ok', $j)) {
            return integration_result('retry', ['http' => 503, 'ip' => $resp['ip'],
                'error' => 'm0nitor answered, but its detector has not run recently (detector_ok=false)']) + ['version' => $version];
        }
        $res = integration_classify_response($resp, false, integration_destination_secrets_list($dest));
        if ($res['outcome'] === 'success' && !(is_array($j) && array_key_exists('detector_ok', $j))) {
            return integration_result('permanent', ['http' => $resp['status'], 'ip' => $resp['ip'],
                'error' => 'the URL answered, but not like m0nitor (/netmon/healthz returned no detector_ok)']);
        }
        return $res + ['version' => $version];
    }
}

if (!function_exists('m0nitor_verify')) {
    /**
     * Authenticate one inbound webhook. Every failure looks the same to the caller; the reason is for the log.
     *
     * @param array $hdr signature (X-Netmon-Signature), authorization (Authorization)
     * @return array{ok:bool, reason:string, duplicate:bool}
     */
    function m0nitor_verify(?array $dest, string $raw, array $hdr): array {
        $fail = fn(string $why) => ['ok' => false, 'reason' => $why, 'duplicate' => false];
        if (!$dest || ($dest['type'] ?? '') !== 'm0nitor' || empty($dest['enabled'])) { return $fail('destination not eligible'); }
        $secret = (string)($dest['secrets']['inbound_secret'] ?? '');
        if ($secret === '') { return $fail('destination has no HMAC secret'); }
        $sig = strtolower(trim((string)($hdr['signature'] ?? '')));
        if (!preg_match('/^sha256=[0-9a-f]{64}$/', $sig)) { return $fail('missing or malformed X-Netmon-Signature'); }
        if (!hash_equals('sha256=' . hash_hmac('sha256', $raw, $secret), $sig)) { return $fail('bad signature'); }
        $auth = (string)($dest['secrets']['auth_header'] ?? '');
        if ($auth !== '' && !hash_equals($auth, trim((string)($hdr['authorization'] ?? '')))) { return $fail('bad Authorization header'); }
        // The signature covers the whole body, so it identifies the message. Seen before: accept, change nothing.
        $ins = db()->prepare('INSERT IGNORE INTO integration_inbound_nonces (destination_id, nonce_hash, seen_at) VALUES (?,?,NOW())');
        $ins->execute([(int)$dest['id'], hash('sha256', 'm0n-sig:' . $sig)]);
        return ['ok' => true, 'reason' => '', 'duplicate' => $ins->rowCount() === 0];
    }
}

if (!function_exists('m0nitor_parse')) {
    /**
     * Classify a verified body. @return array{kind:string, id:int, msg:array} kind finding|recovery|test|summary|invalid
     */
    function m0nitor_parse(string $raw): array {
        $j = json_decode($raw, true);
        if (!is_array($j) || array_is_list($j) || !is_string($j['title'] ?? null)) { return ['kind' => 'invalid', 'id' => 0, 'msg' => []]; }
        if (($j['test'] ?? false) === true) { return ['kind' => 'test', 'id' => 0, 'msg' => $j]; }
        $id = $j['id'] ?? null;
        if (is_string($id) && ctype_digit($id) && strlen($id) < 19) { $id = (int)$id; }
        if (!is_int($id) || $id <= 0) { return ['kind' => 'summary', 'id' => 0, 'msg' => $j]; }
        if (str_starts_with($j['title'], '[RECOVERED]')) { return ['kind' => 'recovery', 'id' => $id, 'msg' => $j]; }
        if (!isset(M0NITOR_SEVERITY[$j['severity'] ?? ''])) { return ['kind' => 'invalid', 'id' => $id, 'msg' => $j]; }
        return ['kind' => 'finding', 'id' => $id, 'msg' => $j];
    }
}

if (!function_exists('m0nitor_value_matches')) {
    /** An asset against one configured value: exact (case-insensitive) or, for an address, inside a CIDR. */
    function m0nitor_value_matches(string $asset, string $value): ?string {
        if ($value === '' || $asset === '') { return null; }
        if (strcasecmp($asset, $value) === 0) { return 'exact'; }
        if (str_contains($value, '/') && filter_var($asset, FILTER_VALIDATE_IP)) {
            [$net, $bits] = explode('/', $value, 2);
            $nb = @inet_pton($net);
            $ab = @inet_pton($asset);
            if ($nb !== false && $ab !== false && ctype_digit($bits) && (int)$bits <= strlen($nb) * 8
                && integration_cidr_match($ab, $nb, (int)$bits)) {
                return 'cidr';
            }
        }
        return null;
    }
}

if (!function_exists('m0nitor_links')) {
    /** Firewall links of a destination with each firewall's identity, limited to the destination's customer. */
    function m0nitor_links(array $dest): array {
        $sql = 'SELECT l.*, f.hostname, f.ip_address, f.wan_ip, f.lan_ip, f.customer_id
                  FROM m0nitor_firewall_links l JOIN firewalls f ON f.id = l.firewall_id
                 WHERE l.destination_id = ?';
        $p = [(int)$dest['id']];
        if ($dest['customer_id'] !== null && $dest['customer_id'] !== '') { $sql .= ' AND f.customer_id = ?'; $p[] = (int)$dest['customer_id']; }
        $s = db()->prepare($sql . ' ORDER BY f.hostname');
        $s->execute($p);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('m0nitor_match_values')) {
    /** @return string[] the configured values of a link, one per line. */
    function m0nitor_match_values(?string $text): array {
        return array_values(array_filter(array_map('trim', preg_split('/\R/', (string)$text) ?: []), fn($v) => $v !== ''));
    }
}

if (!function_exists('m0nitor_match_firewall')) {
    /**
     * Which linked firewall a finding's asset belongs to.
     * Order: a single exact match, then a single CIDR match, then the one link marked "*" (catch-all). Two candidates at
     * the same level are ambiguous and attach nothing.
     * @return array{0:?array, 1:string} [link row or null, reason]
     */
    function m0nitor_match_firewall(array $dest, string $asset): array {
        $links = m0nitor_links($dest);
        if (!$links) { return [null, 'no firewall is linked to this m0nitor']; }
        $by = ['exact' => [], 'cidr' => [], 'catch_all' => []];
        foreach ($links as $l) {
            $values = m0nitor_match_values($l['match_values']);
            if (in_array('*', $values, true)) { $by['catch_all'][$l['firewall_id']] = $l; }
            $own = array_filter([$l['hostname'], $l['ip_address'], $l['wan_ip'], $l['lan_ip']], fn($v) => (string)$v !== '');
            foreach (array_merge($values, array_map('strval', $own)) as $v) {
                $m = $v === '*' ? null : m0nitor_value_matches($asset, $v);
                if ($m) { $by[$m][$l['firewall_id']] = $l; }
            }
        }
        foreach (['exact' => 'asset matches', 'cidr' => 'asset inside a configured network of', 'catch_all' => 'catch-all link to'] as $lvl => $why) {
            if (count($by[$lvl]) === 1) {
                $l = reset($by[$lvl]);
                return [$l, "{$why} {$l['hostname']}"];
            }
            if (count($by[$lvl]) > 1) {
                return [null, 'ambiguous: ' . implode(', ', array_map(fn($x) => $x['hostname'], $by[$lvl])) . ' all match'];
            }
        }
        return [null, $asset === '' ? 'finding names no asset and no catch-all link exists' : 'no linked firewall matches asset ' . $asset];
    }
}

if (!function_exists('m0nitor_finding_row')) {
    function m0nitor_finding_row(int $destId, int $findingId): ?array {
        $s = db()->prepare('SELECT * FROM m0nitor_findings WHERE destination_id = ? AND finding_id = ?');
        $s->execute([$destId, $findingId]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}

if (!function_exists('m0nitor_finding_store')) {
    /** Insert or update the record of one finding. */
    function m0nitor_finding_store(array $dest, int $findingId, array $set): void {
        $cols = ['firewall_id', 'customer_id', 'incident_id', 'state', 'rule', 'asset', 'severity', 'confidence', 'title', 'link', 'match_reason'];
        $vals = [];
        foreach ($cols as $c) { $vals[] = $set[$c] ?? null; }
        $upd = implode(', ', array_map(fn($c) => "{$c} = VALUES({$c})", $cols));
        db()->prepare('INSERT INTO m0nitor_findings (destination_id, finding_id, ' . implode(', ', $cols) . ', last_received_at)
                       VALUES (?, ?, ' . implode(', ', array_fill(0, count($cols), '?')) . ', NOW())
                       ON DUPLICATE KEY UPDATE ' . $upd . ', last_received_at = NOW()')
            ->execute(array_merge([(int)$dest['id'], $findingId], $vals));
    }
}

if (!function_exists('m0nitor_apply_finding')) {
    /** Raise (or refresh) the incident for one finding. @return array{code:int, result:string, detail:string, incident:?int, customer:?int} */
    function m0nitor_apply_finding(array $dest, int $fid, array $msg): array {
        require_once __DIR__ . '/../alerting.php';
        require_once __DIR__ . '/../alert_policy.php';
        $row = m0nitor_finding_row((int)$dest['id'], $fid);
        $out = fn(int $code, string $result, string $detail, ?int $inc = null, ?int $cust = null) =>
            ['code' => $code, 'result' => $result, 'detail' => $detail, 'incident' => $inc, 'customer' => $cust];
        if ($row && $row['state'] === 'resolved') {
            return $out(200, 'ignored', 'finding already resolved; not reopened', $row['incident_id'] ? (int)$row['incident_id'] : null);
        }
        $sev = (string)$msg['severity'];
        $asset = integration_clean_text(is_scalar($msg['asset'] ?? null) ? (string)$msg['asset'] : '', 191);
        $rule = integration_clean_text(is_scalar($msg['rule'] ?? null) ? (string)$msg['rule'] : '', 64);
        $conf = integration_clean_text(is_scalar($msg['confidence'] ?? null) ? (string)$msg['confidence'] : '', 16);
        $title = trim((string)preg_replace('/^\[[A-Z]+\]\s*/', '', integration_clean_text((string)$msg['title'], 240)));
        $base = m0nitor_base_url($dest['config']);
        $link = $base !== '' ? $base . '/netmon/alert/' . $fid : null;
        $record = ['rule' => $rule, 'asset' => $asset, 'severity' => $sev, 'confidence' => $conf, 'title' => $title !== '' ? $title : 'm0nitor finding', 'link' => $link];

        // Already attached: keep it there (a link edited later does not move an open incident).
        if ($row && $row['state'] === 'open' && $row['firewall_id']) {
            $fw = ['firewall_id' => (int)$row['firewall_id'], 'hostname' => '', 'customer_id' => $row['customer_id']];
            $reason = (string)$row['match_reason'];
        } else {
            [$fw, $reason] = m0nitor_match_firewall($dest, $asset);
        }
        if (!$fw) {
            m0nitor_finding_store($dest, $fid, $record + ['state' => 'unmatched', 'match_reason' => substr($reason, 0, 191)]);
            return $out(200, 'unmatched', $reason);
        }
        $fwId = (int)$fw['firewall_id'];
        $cust = $fw['customer_id'] !== null ? (int)$fw['customer_id'] : null;
        $objectKey = 'm0n:' . (int)$dest['id'] . ':' . $fid;
        if (!alert_policy_allows(M0NITOR_ALERT_TYPE, $fwId, $objectKey)) {
            m0nitor_finding_store($dest, $fid, $record + ['state' => 'muted', 'firewall_id' => $fwId, 'customer_id' => $cust, 'match_reason' => substr($reason, 0, 191)]);
            return $out(200, 'muted', 'm0nitor findings are muted by alert policy for this firewall', null, $cust);
        }
        $text = integration_clean_text(integration_redact_string(is_string($msg['text'] ?? null) ? $msg['text'] : ''), 2000);
        $isNew = !$row || $row['state'] !== 'open';
        $inc = alert_raise(M0NITOR_ALERT_TYPE, [
            'firewall_id' => $fwId, 'object_key' => $objectKey, 'severity' => M0NITOR_SEVERITY[$sev],
            'title' => 'm0nitor: ' . $record['title'],
            'detail' => $text !== '' ? $text : null,
            'metadata' => ['source' => 'm0nitor', 'destination_id' => (int)$dest['id'], 'finding_id' => $fid, 'rule' => $rule,
                           'asset' => $asset, 'confidence' => $conf, 'm0nitor_severity' => $sev, 'link' => $link, 'matched' => $reason],
        ]);
        if ($inc <= 0) {
            return $out(500, 'error', 'could not record the incident', null, $cust);
        }
        if ($isNew) {
            alert_incident_event($inc, 'updated', 'From m0nitor finding #' . $fid . ($rule !== '' ? " ({$rule})" : '') . ($link ? ': ' . $link : ''), 'm0nitor:' . $dest['name']);
        }
        m0nitor_finding_store($dest, $fid, $record + ['state' => 'open', 'firewall_id' => $fwId, 'customer_id' => $cust, 'incident_id' => $inc,
            'match_reason' => substr($reason, 0, 191)]);
        return $out(200, $isNew ? 'raised' : 'refreshed', $reason, $inc, $cust);
    }
}

if (!function_exists('m0nitor_apply_recovery')) {
    /** m0nitor says a health finding cleared: resolve its incident. */
    function m0nitor_apply_recovery(array $dest, int $fid): array {
        require_once __DIR__ . '/../alerting.php';
        $row = m0nitor_finding_row((int)$dest['id'], $fid);
        $res = ['code' => 200, 'result' => 'ignored', 'detail' => 'unknown finding', 'incident' => null, 'customer' => null];
        if (!$row) { return $res; }
        $res['customer'] = $row['customer_id'] !== null ? (int)$row['customer_id'] : null;
        $res['incident'] = $row['incident_id'] ? (int)$row['incident_id'] : null;
        if ($row['state'] === 'resolved') { return ['detail' => 'already resolved'] + $res; }
        if ($row['incident_id']) {
            $s = db()->prepare('SELECT * FROM alert_incidents WHERE id = ?');
            $s->execute([(int)$row['incident_id']]);
            if ($inc = $s->fetch(PDO::FETCH_ASSOC)) {
                alert_resolve_incident($inc, 'm0nitor reports the check is healthy again (finding #' . $fid . ')');
            }
        }
        db()->prepare("UPDATE m0nitor_findings SET state = 'resolved', resolved_at = NOW(), last_received_at = NOW() WHERE id = ?")->execute([(int)$row['id']]);
        return ['result' => 'resolved', 'detail' => 'finding recovered'] + $res;
    }
}

if (!function_exists('m0nitor_inbound_handle')) {
    /**
     * Full handling of one webhook from m0nitor. @return array{code:int, body:array}
     * @param array $hdr signature, authorization
     */
    function m0nitor_inbound_handle(int $destId, string $raw, array $hdr, ?string $ip = null): array {
        if (strlen($raw) > M0NITOR_MAX_BODY) {
            integration_inbound_log(null, 'rejected', null, null, null, null, 'm0nitor: payload too large', $ip);
            return ['code' => 413, 'body' => ['ok' => false, 'error' => 'payload too large']];
        }
        $dest = $destId > 0 ? integration_destination_load($destId) : null;
        $v = m0nitor_verify($dest, $raw, $hdr);
        if (!$v['ok']) {
            integration_inbound_log($dest ? $destId : null, 'rejected', null, null, null, null, 'm0nitor: ' . $v['reason'], $ip);
            return ['code' => 401, 'body' => ['ok' => false, 'error' => 'unauthorized']];
        }
        if ($v['duplicate']) {
            integration_inbound_log($destId, 'duplicate', null, null, null, null, 'm0nitor: identical message already received', $ip);
            return ['code' => 200, 'body' => ['ok' => true, 'result' => 'duplicate']];
        }
        $p = m0nitor_parse($raw);
        $ext = $p['id'] ? 'm0nitor:' . $p['id'] : null;
        switch ($p['kind']) {
            case 'invalid':
                integration_inbound_log($destId, 'bad_request', null, $ext, null, null, 'm0nitor: not a m0nitor notification', $ip);
                return ['code' => 400, 'body' => ['ok' => false, 'error' => 'invalid payload']];
            case 'test':
            case 'summary':
                integration_inbound_log($destId, 'received', $p['kind'], null, null, $dest['customer_id'], 'm0nitor ' . $p['kind'] . ' message received; nothing to record', $ip);
                return ['code' => 200, 'body' => ['ok' => true, 'result' => $p['kind']]];
            case 'recovery':
                $r = m0nitor_apply_recovery($dest, $p['id']);
                break;
            default:
                try {
                    $r = m0nitor_apply_finding($dest, $p['id'], $p['msg']);
                } catch (Throwable $e) {
                    error_log('OPNMGR m0nitor: finding ' . $p['id'] . ' failed: ' . $e->getMessage());
                    $r = ['code' => 500, 'result' => 'error', 'detail' => 'internal error', 'incident' => null, 'customer' => null];
                }
        }
        integration_inbound_log($destId, $r['result'], $p['kind'], $ext, $r['incident'], $r['customer'], 'm0nitor: ' . $r['detail'], $ip);
        if ($r['code'] >= 500) {
            // Not recorded as seen, so m0nitor's own retry is processed.
            db()->prepare('DELETE FROM integration_inbound_nonces WHERE destination_id = ? AND nonce_hash = ?')
                ->execute([$destId, hash('sha256', 'm0n-sig:' . strtolower(trim((string)($hdr['signature'] ?? ''))))]);
        }
        return ['code' => $r['code'], 'body' => ['ok' => $r['code'] < 400, 'result' => $r['result']]];
    }
}

// ---- links between a destination and the firewalls it reports on --------------------------------------------------

if (!function_exists('m0nitor_validate_link_input')) {
    /** @return array{0:?string, 1:?string, 2:string} [site id or null, normalised match text or null, error] */
    function m0nitor_validate_link_input(string $site, string $matchText): array {
        $site = trim($site);
        if ($site !== '' && !preg_match('/^[A-Za-z0-9._-]{1,64}$/', $site)) {
            return [null, null, 'm0nitor site id: letters, digits, dot, dash and underscore only (max 64)'];
        }
        $values = m0nitor_match_values($matchText);
        if (count($values) > 50) { return [null, null, 'At most 50 match values']; }
        foreach ($values as $v) {
            if (strlen($v) > 191 || !preg_match('#^(\*|[A-Za-z0-9._:@/-]+)$#', $v)) {
                return [null, null, 'Match value "' . mb_substr($v, 0, 40) . '" is not a device id, address, CIDR or *'];
            }
            if (str_contains($v, '/')) {
                [$n, $b] = explode('/', $v, 2);
                $nb = @inet_pton($n);
                if ($nb === false || !ctype_digit($b) || (int)$b > strlen($nb) * 8) { return [null, null, "\"{$v}\" is not a valid CIDR"]; }
            }
        }
        return [$site !== '' ? $site : null, $values ? implode("\n", array_values(array_unique($values))) : null, ''];
    }
}

if (!function_exists('m0nitor_link_save')) {
    /**
     * Link (or update the link of) a firewall to a m0nitor destination. The caller has checked integration.manage and
     * CSRF; this checks the destination type, customer scope and that the firewall belongs to the destination's customer.
     * @return array{ok:bool, error:string}
     */
    function m0nitor_link_save(int $destId, int $firewallId, string $site, string $matchText, string $actor): array {
        $dest = integration_destination_load($destId);
        if (!$dest || $dest['type'] !== 'm0nitor' || !integration_can_see_customer($dest['customer_id'] !== null ? (int)$dest['customer_id'] : null)) {
            return ['ok' => false, 'error' => 'Unknown m0nitor destination'];
        }
        $s = db()->prepare('SELECT id, hostname, customer_id FROM firewalls WHERE id = ?');
        $s->execute([$firewallId]);
        $fw = $s->fetch(PDO::FETCH_ASSOC);
        if (!$fw || !scope_can_firewall($firewallId)) { return ['ok' => false, 'error' => 'Unknown firewall']; }
        if ($dest['customer_id'] !== null && (int)$fw['customer_id'] !== (int)$dest['customer_id']) {
            return ['ok' => false, 'error' => 'That firewall belongs to another customer than this destination'];
        }
        [$siteId, $match, $err] = m0nitor_validate_link_input($site, $matchText);
        if ($err !== '') { return ['ok' => false, 'error' => $err]; }
        if ($match !== null && in_array('*', explode("\n", $match), true)) {
            $c = db()->prepare("SELECT COUNT(*) FROM m0nitor_firewall_links WHERE destination_id = ? AND firewall_id <> ?
                                 AND CONCAT('\n', COALESCE(match_values, ''), '\n') LIKE '%\n*\n%'");
            $c->execute([$destId, $firewallId]);
            if ((int)$c->fetchColumn() > 0) { return ['ok' => false, 'error' => 'Another firewall already has the catch-all (*) for this m0nitor']; }
        }
        db()->prepare('INSERT INTO m0nitor_firewall_links (destination_id, firewall_id, site_id, match_values, created_by) VALUES (?,?,?,?,?)
                       ON DUPLICATE KEY UPDATE site_id = VALUES(site_id), match_values = VALUES(match_values)')
            ->execute([$destId, $firewallId, $siteId, $match, $actor]);
        audit_log('integration.m0nitor_link_saved', ['object_type' => 'integration_destination', 'object_id' => (string)$destId,
            'firewall_id' => $firewallId, 'customer_id' => $fw['customer_id'] !== null ? (int)$fw['customer_id'] : null,
            'message' => "m0nitor destination '{$dest['name']}' linked to firewall {$fw['hostname']} by {$actor}",
            'metadata' => ['site_id' => $siteId, 'match_values' => $match !== null ? count(explode("\n", $match)) : 0]]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('m0nitor_link_delete')) {
    function m0nitor_link_delete(int $destId, int $firewallId, string $actor): bool {
        $dest = integration_destination_load($destId);
        if (!$dest || $dest['type'] !== 'm0nitor' || !integration_can_see_customer($dest['customer_id'] !== null ? (int)$dest['customer_id'] : null)
            || !scope_can_firewall($firewallId)) {
            return false;
        }
        $d = db()->prepare('DELETE FROM m0nitor_firewall_links WHERE destination_id = ? AND firewall_id = ?');
        $d->execute([$destId, $firewallId]);
        if ($d->rowCount() === 0) { return false; }
        audit_log('integration.m0nitor_link_removed', ['object_type' => 'integration_destination', 'object_id' => (string)$destId,
            'firewall_id' => $firewallId, 'message' => "m0nitor link to firewall #{$firewallId} removed by {$actor}"]);
        return true;
    }
}

if (!function_exists('m0nitor_firewall_deeplinks')) {
    /**
     * Links from a firewall page into m0nitor: one per enabled m0nitor destination linked to the firewall.
     * @return array<int, array{name:string, url:string}>
     */
    function m0nitor_firewall_deeplinks(int $firewallId): array {
        try {
            $s = db()->prepare("SELECT d.name, d.config_json, l.site_id FROM m0nitor_firewall_links l
                                  JOIN integration_destinations d ON d.id = l.destination_id
                                 WHERE l.firewall_id = ? AND d.type = 'm0nitor' AND d.enabled = 1 ORDER BY d.name");
            $s->execute([$firewallId]);
            $rows = $s->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            return [];   // before migration 0088
        }
        $o = [];
        foreach ($rows as $r) {
            $base = m0nitor_base_url(json_decode((string)$r['config_json'], true) ?: []);
            if ($base === '') { continue; }
            $o[] = ['name' => (string)$r['name'],
                    'url' => $base . '/netmon/' . ($r['site_id'] !== null && $r['site_id'] !== '' ? '?site=' . rawurlencode((string)$r['site_id']) : '')];
        }
        return $o;
    }
}

if (!function_exists('m0nitor_destinations')) {
    /** m0nitor destinations the current user may see. */
    function m0nitor_destinations(): array {
        return array_values(array_filter(integration_destination_list(), fn($d) => $d['type'] === 'm0nitor'));
    }
}
