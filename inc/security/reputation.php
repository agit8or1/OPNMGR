<?php
/**
 * Security Center: IP reputation enforcement (3.89.0).
 *
 * A policy-template component `ip_reputation` renders, per firewall:
 *   - a URL-table alias the firewall refreshes itself from OPNManager (api/security_rep_list.php, authenticated by
 *     a per-firewall token in the URL), and
 *   - block rules: inbound (source = alias) on the chosen WAN-side interfaces and/or outbound (destination = alias)
 *     on the chosen internal interfaces. Monitor mode installs the alias only and blocks nothing.
 * It goes through the existing plan -> approve -> lab-gated apply -> watchdog -> readback pipeline like every other
 * template component; nothing here writes to a firewall directly.
 *
 * The served list is composed at fetch time from the firewall's deployed revision:
 *   union(active datasets of the selected feeds, manual block entries for the firewall's customer and global)
 *   minus allow-list entries (manual allow + allow feeds; partially overlapping networks are split)
 *   minus every network containing a manager address or one of the firewall's own addresses (never lock out).
 * Feeds whose terms do not clearly allow re-serving their data to firewalls are refused at plan time unless an
 * administrator confirmed redistribution for that feed, or it is a custom / customer-specific feed.
 *
 * @since 3.89.0
 */

require_once __DIR__ . '/feeds.php';

const SECURITY_REP_ENDPOINT = '/api/security_rep_list.php';
const SECURITY_REP_DEPLOYED = ['applying', 'verifying', 'confirming', 'succeeded'];

if (!function_exists('security_rep_secret')) {
    /** Server-side secret for list tokens (generated once, stored in settings). */
    function security_rep_secret(): string
    {
        $s = security_setting('security_rep_token_secret', '');
        if (strlen($s) !== 64) {
            $s = bin2hex(random_bytes(32));
            db()->prepare('INSERT INTO settings (`name`, `value`) VALUES ("security_rep_token_secret", ?) ON DUPLICATE KEY UPDATE `value` = IF(CHAR_LENGTH(`value`) = 64, `value`, VALUES(`value`))')
                ->execute([$s]);
            $s = security_setting('security_rep_token_secret', $s);
        }
        return $s;
    }

    /** Deterministic per (firewall, template, component) token: the plan, and so its approval hash, stays stable. */
    function security_rep_token(int $firewallId, int $templateId, string $key): string
    {
        return hash_hmac('sha256', "security-rep-list/v1|{$firewallId}|{$templateId}|{$key}", security_rep_secret());
    }

    function security_rep_url(int $firewallId, int $templateId, string $key): string
    {
        $base = function_exists('opnmgr_server_url') ? rtrim(opnmgr_server_url(), '/') : '';
        return $base . SECURITY_REP_ENDPOINT . '?f=' . $firewallId . '&k=' . $templateId . '.' . $key . '&t=' . security_rep_token($firewallId, $templateId, $key);
    }

    /** Alias name used on the firewall for a component. */
    function security_rep_alias_name(array $c): string
    {
        return substr((string)$c['name'], 0, 31);
    }

    /**
     * Whether a feed may be delivered to firewalls through OPNManager.
     * @return array{ok:bool, reason:string}
     */
    function security_rep_delivery_allowed(array $p): array
    {
        if ($p['list_kind'] !== 'block') {
            return ['ok' => false, 'reason' => 'it is an allow list'];
        }
        if (!array_intersect(['ipv4', 'ipv6'], security_feed_types($p))) {
            return ['ok' => false, 'reason' => 'it has no IP data (domain and URL feeds are not IP block lists)'];
        }
        if (!(int)$p['enabled']) {
            return ['ok' => false, 'reason' => 'it is disabled'];
        }
        if ($p['redistribution'] === 'allowed' || !(int)$p['builtin'] || $p['customer_id'] !== null || !empty($p['redistribution_confirmed_at'])) {
            return ['ok' => true, 'reason' => ''];
        }
        return ['ok' => false, 'reason' => "its terms do not clearly allow re-serving the data to firewalls (redistribution: {$p['redistribution']}); "
            . 'an administrator can confirm redistribution for this feed under Threat feeds, or use a customer-specific feed with the customer\'s own credentials'];
    }

    function security_rep_feed_by_slug(string $slug): ?array
    {
        $s = db()->prepare('SELECT * FROM security_feed_providers WHERE slug = ?');
        $s->execute([$slug]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}

if (!function_exists('security_rep_feed_state')) {
    /**
     * What a feed needs before the IP reputation page can use it (3.104.2):
     *   ready     deliverable now
     *   enable    switched off and/or its terms not yet confirmed: the page's one confirmation enables it
     *   key       it needs an API key that has not been entered (Threat intelligence)
     *   no        cannot be used (allow list, no IP data)
     * @return array{state:string, reason:string}
     */
    function security_rep_feed_state(array $p): array
    {
        if ($p['list_kind'] !== 'block' || !array_intersect(['ipv4', 'ipv6'], security_feed_types($p))) {
            return ['state' => 'no', 'reason' => security_rep_delivery_allowed($p)['reason']];
        }
        if (($p['auth_type'] ?? 'none') !== 'none' && empty($p['credential_enc'])) {
            return ['state' => 'key', 'reason' => 'needs an API key (Threat feeds)'];
        }
        if (security_rep_delivery_allowed($p)['ok']) {
            return ['state' => 'ready', 'reason' => ''];
        }
        // An explicit "not allowed" is never overridden by the page's general terms confirmation; an administrator with a
        // licence confirms that feed on its own under Threat feeds > Settings.
        if ($p['redistribution'] === 'not_allowed' && (int)$p['builtin'] && $p['customer_id'] === null && empty($p['redistribution_confirmed_at'])) {
            return ['state' => 'no', 'reason' => 'its terms do not allow serving it to firewalls (with a licence that does, confirm it under Threat feeds > Settings)'];
        }
        return ['state' => 'enable', 'reason' => (int)$p['enabled'] ? 'its terms need confirming' : 'off until selected'];
    }

    /**
     * One step from the IP reputation page (3.104.2): enable the selected feeds (with one confirmation of their terms),
     * save and publish the template, assign it to the chosen firewalls or customer, and plan the deployment. The plan
     * still needs approval (and, for a firewall not yet allowed to receive changes, an administrator's permission),
     * so nothing reaches a firewall from this call.
     * @return array{ok:bool, error:string, deployment_id:int, notes:string[]}
     */
    function security_rep_protect(array $in, string $actor): array
    {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'deployment_id' => 0, 'notes' => []];
        require_once __DIR__ . '/feeds.php';
        $slugs = array_values(array_unique(array_filter(array_map('strval', (array)($in['feeds'] ?? [])))));
        if (!$slugs) { return $fail('Select at least one feed'); }
        // Targets first, so nothing is enabled for a request that cannot be planned.
        $fws = [];
        $cust = (int)($in['customer_id'] ?? 0);
        if ($cust > 0) {
            if (!scope_can_customer($cust)) { return $fail('Customer not found'); }
            [$sw, $sp] = scope_sql('customer_id');
            $q = db()->prepare("SELECT id FROM firewalls WHERE customer_id = ? AND {$sw}");
            $q->execute(array_merge([$cust], $sp));
            $fws = array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
        } else {
            foreach ((array)($in['firewall_ids'] ?? []) as $f) {
                if (!scope_can_firewall((int)$f)) { return $fail("Firewall #{$f} is outside your scope"); }
                $fws[] = (int)$f;
            }
        }
        $fws = array_values(array_unique(array_filter($fws)));
        if (!$fws) { return $fail('Choose the firewalls to protect, or a customer with firewalls'); }
        $notes = [];
        foreach ($slugs as $slug) {
            $p = security_rep_feed_by_slug($slug);
            if (!$p) { return $fail("Unknown feed {$slug}"); }
            $st = security_rep_feed_state($p);
            if ($st['state'] === 'ready') { continue; }
            if ($st['state'] !== 'enable') { return $fail("{$p['name']}: {$st['reason']}"); }
            if (!can('security.feeds')) { return $fail("{$p['name']} is off; turning feeds on needs the threat-feed permission (administrators)"); }
            if (empty($in['terms_ack'])) { return $fail("Confirm that the selected feeds' terms allow your use and serving them to your firewalls"); }
            if (!(int)$p['enabled']) {
                $r = security_feed_update_settings((int)$p['id'], ['enabled' => 1, 'license_ack' => 1, 'refresh_minutes' => $p['refresh_minutes'],
                    'confidence_threshold' => $p['confidence_threshold'] ?? '', 'max_change_pct' => $p['max_change_pct'], 'stale_after_hours' => $p['stale_after_hours'],
                    'stale_action' => $p['stale_action'], 'max_entries' => $p['max_entries']], $actor);
                if (!$r['ok']) { return $fail("{$p['name']}: {$r['error']}"); }
                $notes[] = "{$p['name']} enabled (first download within minutes)";
            }
            $p = security_rep_feed_by_slug($slug);
            if (!security_rep_delivery_allowed($p)['ok']) {
                $r = security_rep_confirm_redistribution((int)$p['id'], true, $actor);
                if (!$r['ok']) { return $fail("{$p['name']}: {$r['error']}"); }
            }
        }
        $t = security_rep_save_template($in, $actor);
        if (!$t['ok']) { return $fail(ucfirst($t['error'])); }
        $pub = policy_revision_publish((int)$t['revision_id']);
        if (!$pub['ok']) { return $fail(implode('; ', (array)($pub['errors'] ?? ['The template could not be published']))); }
        $tid = (int)$t['template_id'];
        $rid = (int)$t['revision_id'];
        // Replace this template's earlier assignments at the same scopes, then assign the new revision.
        $scopes = $cust > 0 ? [['customer', $cust]] : array_map(fn($f) => ['firewall', $f], $fws);
        foreach ($scopes as [$type, $id]) {
            db()->prepare('UPDATE policy_assignments SET is_active = 0 WHERE template_id = ? AND scope_type = ? AND scope_id = ? AND is_active = 1')->execute([$tid, $type, $id]);
            $a = policy_assignment_create($tid, $rid, $type, $id);
            if (!$a['ok']) { return $fail($a['error']); }
        }
        $d = policy_deployment_create($rid, $fws, 'IP reputation: ' . implode(', ', $slugs));
        if (!$d['ok']) { return $fail($d['error']); }
        audit_log('security.reputation.protect', ['object_type' => 'policy_deployment', 'object_id' => (string)$d['id'],
            'message' => 'IP reputation planned for ' . count($fws) . ' firewall(s) with ' . implode(', ', $slugs), 'metadata' => ['feeds' => $slugs, 'firewalls' => $fws]]);
        return ['ok' => true, 'error' => '', 'deployment_id' => (int)$d['id'], 'notes' => $notes];
    }
}

// --- CIDR set arithmetic -----------------------------------------------------------------------------------------

if (!function_exists('security_rep_subtract')) {
    /**
     * $net minus $hole (both canonical CIDR), as a list of canonical CIDRs. Splits the network as needed.
     */
    function security_rep_subtract(string $net, string $hole): array
    {
        if (!security_net_contains($net, $hole) && !security_net_contains($hole, $net)) {
            return [$net];
        }
        if (security_net_contains($hole, $net)) {
            return [];
        }
        // $hole lies strictly inside $net: split $net into its two halves and recurse into the half holding $hole.
        [$a, $p] = explode('/', $net);
        $bin = inet_pton($a);
        $p = (int)$p;
        $bitByte = intdiv($p, 8);
        $low = $bin;
        $high = $bin;
        $high[$bitByte] = chr(ord($high[$bitByte]) | (0x80 >> ($p % 8)));
        $halves = [inet_ntop($low) . '/' . ($p + 1), inet_ntop($high) . '/' . ($p + 1)];
        $out = [];
        foreach ($halves as $half) {
            foreach (security_rep_subtract($half, $hole) as $piece) {
                $out[] = $piece;
            }
        }
        return $out;
    }

    /** Apply every hole to every network. Bounded: a hole can split one network into at most prefix-difference pieces. */
    function security_rep_subtract_all(array $nets, array $holes): array
    {
        foreach ($holes as $hole) {
            $next = [];
            foreach ($nets as $n) {
                foreach (security_rep_subtract($n, $hole) as $piece) {
                    $next[$piece] = true;
                }
            }
            $nets = array_keys($next);
        }
        sort($nets, SORT_STRING);
        return $nets;
    }
}

// --- the deployed component and its list --------------------------------------------------------------------------

if (!function_exists('security_rep_deployed_component')) {
    /**
     * The ip_reputation component as deployed to a firewall: from the newest deployment target of that template
     * on that firewall that reached apply. Null when the firewall does not run it.
     *
     * @return array{component:array, revision_id:int, template_id:int, target_status:string, template_name:string}|null
     */
    function security_rep_deployed_component(int $firewallId, int $templateId, string $key): ?array
    {
        $s = db()->prepare('SELECT t.status, d.revision_id, r.content, tp.name
                            FROM policy_deployment_targets t
                            JOIN policy_deployments d ON d.id = t.deployment_id
                            JOIN policy_template_revisions r ON r.id = d.revision_id
                            JOIN policy_templates tp ON tp.id = r.template_id
                            WHERE t.firewall_id = ? AND r.template_id = ? AND t.status IN ("applying","verifying","confirming","succeeded")
                            ORDER BY t.id DESC LIMIT 1');
        $s->execute([$firewallId, $templateId]);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            return null;
        }
        $content = json_decode((string)$row['content'], true);
        foreach ((array)($content['components'] ?? []) as $c) {
            if (in_array($c['type'] ?? '', ['ip_reputation', 'geo_restriction', 'dns_blocklist'], true) && ($c['key'] ?? '') === $key) {
                return ['component' => $c, 'revision_id' => (int)$row['revision_id'], 'template_id' => $templateId,
                        'target_status' => $row['status'], 'template_name' => $row['name']];
            }
        }
        return null;
    }

    /** Addresses that must never be blocked on a firewall: the manager's and the firewall's own. */
    function security_rep_protected_addresses(int $firewallId): array
    {
        $out = [];
        $mgr = function_exists('policy_manager_ips') ? policy_manager_ips() : [];
        $s = db()->prepare('SELECT ip_address, wan_ip FROM firewalls WHERE id = ?');
        $s->execute([$firewallId]);
        $fw = $s->fetch(PDO::FETCH_ASSOC) ?: [];
        foreach (array_merge($mgr, [$fw['ip_address'] ?? '', $fw['wan_ip'] ?? '']) as $ip) {
            $n = security_net_normalize((string)$ip, true);
            if ($n['ok']) {
                $out[$n['value']] = true;
            }
        }
        return array_keys($out);
    }

    /**
     * Compose the list a firewall should enforce for a component.
     *
     * @return array{entries:string[], feeds:array, excluded_feeds:array, manual:int, allow_holes:int, protected_removed:string[], customer_id:?int, below_confidence:int}
     */
    function security_rep_compose(int $firewallId, array $component): array
    {
        $cs = db()->prepare('SELECT customer_id FROM firewalls WHERE id = ?');
        $cs->execute([$firewallId]);
        $cust = $cs->fetchColumn();
        $cust = $cust === false || $cust === null ? null : (int)$cust;
        $set = [];
        $feeds = [];
        $excluded = [];
        $belowConf = 0;
        foreach ((array)($component['feeds'] ?? []) as $slug) {
            $p = security_rep_feed_by_slug((string)$slug);
            if (!$p) {
                $excluded[] = ['feed' => (string)$slug, 'reason' => 'unknown feed'];
                continue;
            }
            if ($p['customer_id'] !== null && (int)$p['customer_id'] !== $cust) {
                $excluded[] = ['feed' => $p['name'], 'reason' => "belongs to another customer"];
                continue;
            }
            $d = security_rep_delivery_allowed($p);
            if (!$d['ok']) {
                $excluded[] = ['feed' => $p['name'], 'reason' => $d['reason']];
                continue;
            }
            $eff = security_feed_effective($p);
            if ($eff['reason'] !== '') {
                $excluded[] = ['feed' => $p['name'], 'reason' => $eff['reason']];
                continue;
            }
            // 3.112.0: the policy's minimum confidence drops scored entries below it; unscored entries are kept.
            $minConf = (int)($component['min_confidence'] ?? 0);
            foreach ($eff['entries'] as $e => $conf) {
                if (!str_contains($e, '/')) { continue; }   // IP entries only (canonical CIDR)
                if ($minConf > 0 && $conf !== null && (int)$conf < $minConf) { $belowConf++; continue; }
                $set[$e] = true;
            }
            $feeds[] = ['feed' => $p['name'], 'version' => $eff['version'], 'entries' => count($eff['entries'])];
        }
        $manual = 0;
        $holes = [];
        $m = db()->prepare('SELECT list_kind, value FROM security_manual_entries WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())
                            AND (customer_id IS NULL OR customer_id <=> ?)');
        $m->execute([$cust]);
        foreach ($m->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if ($row['list_kind'] === 'allow') {
                $holes[] = $row['value'];
            } elseif (!empty($component['include_manual'])) {
                $set[$row['value']] = true;
                $manual++;
            }
        }
        foreach (db()->query('SELECT * FROM security_feed_providers WHERE list_kind = "allow" AND enabled = 1')->fetchAll(PDO::FETCH_ASSOC) as $ap) {
            if ($ap['customer_id'] !== null && (int)$ap['customer_id'] !== $cust) {
                continue;
            }
            foreach (array_keys(security_feed_effective($ap)['entries']) as $e) {
                if (str_contains($e, '/')) {
                    $holes[] = $e;
                }
            }
        }
        $protected = security_rep_protected_addresses($firewallId);
        $entries = array_keys($set);
        // Drop any entry that would cover a protected address (whole entry removed, never split: these must stay reachable).
        $removed = [];
        $entries = array_values(array_filter($entries, function ($e) use ($protected, &$removed) {
            foreach ($protected as $pa) {
                if (security_net_contains($e, $pa)) {
                    $removed[] = $e;
                    return false;
                }
            }
            return true;
        }));
        $entries = security_rep_subtract_all($entries, array_values(array_unique($holes)));
        return ['entries' => $entries, 'feeds' => $feeds, 'excluded_feeds' => $excluded, 'manual' => $manual,
                'allow_holes' => count(array_unique($holes)), 'protected_removed' => $removed, 'customer_id' => $cust,
                'below_confidence' => $belowConf];
    }

    /** Record that a firewall fetched its list (evidence that the data reached it). */
    function security_rep_record_fetch(int $firewallId, int $templateId, string $key, int $count, string $sha, string $ip): void
    {
        db()->prepare('INSERT INTO security_rep_fetches (firewall_id, template_id, component_key, fetched_at, entry_count, sha256, remote_ip, fetch_count)
                       VALUES (?, ?, ?, NOW(), ?, ?, ?, 1)
                       ON DUPLICATE KEY UPDATE fetched_at = NOW(), entry_count = VALUES(entry_count), sha256 = VALUES(sha256),
                           remote_ip = VALUES(remote_ip), fetch_count = fetch_count + 1')
            ->execute([$firewallId, $templateId, mb_substr($key, 0, 48), $count, $sha, mb_substr($ip, 0, 45)]);
    }

    /**
     * Every firewall/component pair currently deployed (for the lookup and the overview).
     * @return array<int, array{firewall_id:int, hostname:string, customer_id:?int, template_id:int, template_name:string, key:string, component:array, fetched_at:?string, entry_count:?int, target_status:string}>
     */
    function security_rep_deployments(string $type = 'ip_reputation'): array
    {
        $rows = db()->query('SELECT t.firewall_id, t.status, r.template_id, r.content, tp.name AS template_name, f.hostname, f.customer_id, t.id AS tid
                             FROM policy_deployment_targets t
                             JOIN policy_deployments d ON d.id = t.deployment_id
                             JOIN policy_template_revisions r ON r.id = d.revision_id
                             JOIN policy_templates tp ON tp.id = r.template_id
                             JOIN firewalls f ON f.id = t.firewall_id
                             WHERE t.status IN ("applying","verifying","confirming","succeeded") AND r.content LIKE ' . db()->quote('%"' . $type . '"%') . '
                             ORDER BY t.id DESC')->fetchAll(PDO::FETCH_ASSOC);
        $seen = [];
        $out = [];
        foreach ($rows as $r) {
            $pair = $r['firewall_id'] . '|' . $r['template_id'];
            if (isset($seen[$pair])) {
                continue;   // only the newest target per firewall and template
            }
            $seen[$pair] = true;
            $content = json_decode((string)$r['content'], true);
            foreach ((array)($content['components'] ?? []) as $c) {
                if (($c['type'] ?? '') !== $type) {
                    continue;
                }
                $f = db()->prepare('SELECT fetched_at, entry_count FROM security_rep_fetches WHERE firewall_id = ? AND template_id = ? AND component_key = ?');
                $f->execute([(int)$r['firewall_id'], (int)$r['template_id'], (string)$c['key']]);
                $fx = $f->fetch(PDO::FETCH_ASSOC) ?: [];
                $out[] = ['firewall_id' => (int)$r['firewall_id'], 'hostname' => $r['hostname'],
                          'customer_id' => $r['customer_id'] !== null ? (int)$r['customer_id'] : null, 'template_id' => (int)$r['template_id'],
                          'template_name' => $r['template_name'], 'key' => (string)$c['key'], 'component' => $c,
                          'fetched_at' => $fx['fetched_at'] ?? null, 'entry_count' => isset($fx['entry_count']) ? (int)$fx['entry_count'] : null,
                          'target_status' => $r['status']];
            }
        }
        return $out;
    }
}

if (!function_exists('security_lookup_enforcement')) {
    /**
     * Enforcement part of the IP lookup: for every deployed ip_reputation component in the user's scope, whether the
     * address is in the list that firewall is served, and why not.
     */
    function security_lookup_enforcement(string $q, array $lookup): array
    {
        $out = [];
        foreach (security_rep_deployments() as $d) {
            if (function_exists('scope_can_firewall') && !scope_can_firewall($d['firewall_id'])) {
                continue;
            }
            $comp = security_rep_compose($d['firewall_id'], $d['component']);
            $hit = array_values(array_filter($comp['entries'], fn($e) => security_net_contains($e, $q) || security_net_contains($q, $e)));
            $c = $d['component'];
            $mode = ($c['mode'] ?? 'block') === 'monitor' ? 'monitor only' : ($c['direction'] ?? 'inbound');
            $where = "{$d['hostname']} - template \"{$d['template_name']}\", component {$d['key']} ({$mode})";
            $fetched = $d['fetched_at'] ? "list last fetched by the firewall {$d['fetched_at']}" : 'the firewall has not fetched the list yet';
            if ($hit) {
                $text = (($c['mode'] ?? 'block') === 'monitor' ? 'Listed (monitor only, not blocked) on ' : 'Blocked on ') . $where . ': matches '
                    . implode(', ', array_slice($hit, 0, 3)) . "; {$fetched}.";
                $out[] = ['firewall_id' => $d['firewall_id'], 'blocked' => ($c['mode'] ?? 'block') !== 'monitor', 'text' => $text];
            } elseif (in_array($q, $comp['protected_removed'], true) || array_filter($comp['protected_removed'], fn($e) => security_net_contains($e, $q))) {
                $out[] = ['firewall_id' => $d['firewall_id'], 'blocked' => false,
                          'text' => "Not blocked on {$where}: the listing covers a protected manager or firewall address and was removed."];
            } elseif (($lookup['feeds'] ?? []) || ($lookup['manual'] ?? [])) {
                $why = $lookup['allow'] ? 'an allow entry exempts it' : 'its feed is not selected for this component, not delivered, or the manual list is not included';
                $out[] = ['firewall_id' => $d['firewall_id'], 'blocked' => false, 'text' => "Not blocked on {$where}: {$why}."];
            }
        }
        // Geographic restrictions (3.90.0)
        if (function_exists('security_geo_compose')) {
            foreach (security_rep_deployments('geo_restriction') as $d) {
                if (function_exists('scope_can_firewall') && !scope_can_firewall($d['firewall_id'])) {
                    continue;
                }
                $c = $d['component'];
                $g = security_geo_compose($d['firewall_id'], $c);
                $hit = (bool)array_filter($g['entries'], fn($e) => security_net_contains($e, $q));
                $what = (($c['mode'] ?? 'allow') === 'allow' ? 'only ' : 'block ') . implode(', ', (array)($c['countries'] ?? []))
                    . (!empty($c['ports']) ? ' on ports ' . implode(', ', $c['ports']) : '');
                $where = "{$d['hostname']} - geographic restriction \"{$what}\" ({$d['template_name']})";
                if ($hit) {
                    $out[] = ['firewall_id' => $d['firewall_id'], 'blocked' => empty($c['monitor']),
                              'text' => (empty($c['monitor']) ? 'Blocked on ' : 'Listed (monitor only) on ') . $where
                                  . ($d['fetched_at'] ? "; list last fetched {$d['fetched_at']}." : '; the firewall has not fetched the list yet.')];
                } else {
                    $out[] = ['firewall_id' => $d['firewall_id'], 'blocked' => false, 'text' => "Not blocked by {$where}."];
                }
            }
        }
        if (!$out) {
            $out[] = ['firewall_id' => 0, 'blocked' => false, 'text' => security_rep_deployments()
                ? 'Not in the list of any IP reputation component deployed to a firewall you can see.'
                : 'No IP reputation component is deployed to any firewall yet, so being listed does not block anything.'];
        }
        return $out;
    }
}

if (!function_exists('security_rep_confirm_redistribution')) {
    function security_rep_confirm_redistribution(int $providerId, bool $confirm, string $actor): array
    {
        $p = security_feed_get($providerId);
        if (!$p) {
            return ['ok' => false, 'error' => 'unknown feed'];
        }
        db()->prepare('UPDATE security_feed_providers SET redistribution_confirmed_by = ?, redistribution_confirmed_at = ? WHERE id = ?')
            ->execute([$confirm ? $actor : null, $confirm ? date('Y-m-d H:i:s') : null, $providerId]);
        audit_log('security.feed.redistribution', ['object_type' => 'security_feed', 'object_id' => $providerId,
            'message' => "{$p['name']}: redistribution to firewalls " . ($confirm ? 'confirmed' : 'confirmation withdrawn')]);
        return ['ok' => true];
    }

    /** Recommended feeds: high-risk malicious-infrastructure block lists that are enabled and deliverable. */
    function security_rep_recommended(): array
    {
        $out = [];
        foreach (db()->query('SELECT * FROM security_feed_providers WHERE list_kind = "block" ORDER BY name')->fetchAll(PDO::FETCH_ASSOC) as $p) {
            if ($p['risk'] === 'high' && in_array($p['category'], ['reputation', 'c2', 'botnet'], true) && security_rep_delivery_allowed($p)['ok']) {
                $out[] = $p['slug'];
            }
        }
        return $out;
    }

    /**
     * Create or update the Security Center IP reputation template: a draft revision whose ip_reputation component
     * (key "ip_reputation") is replaced, other components kept. Publishing, assignment and deployment then use the
     * normal policy pages (approval, lab gating, watchdog, readback).
     *
     * @return array{ok:bool, error?:string, template_id?:int, revision_id?:int}
     */
    function security_rep_save_template(array $in, string $actor): array
    {
        $name = trim((string)($in['template_name'] ?? 'Security Center: IP reputation'));
        $feeds = array_values(array_filter(array_map('strval', (array)($in['feeds'] ?? []))));
        $ifs = fn($v) => array_values(array_filter(array_map('trim', is_array($v) ? $v : explode(',', (string)$v)), fn($i) => policy_valid_iface_key($i)));
        $comp = [
            'key' => 'ip_reputation', 'type' => 'ip_reputation',
            'name' => (string)($in['alias_name'] ?? 'OPNMGR_REPUTATION'),
            'feeds' => $feeds,
            'direction' => in_array($in['direction'] ?? '', ['inbound', 'outbound', 'both'], true) ? $in['direction'] : 'inbound',
            'wan_interfaces' => $ifs($in['wan_interfaces'] ?? 'wan'),
            'lan_interfaces' => $ifs($in['lan_interfaces'] ?? ''),
            'mode' => ($in['mode'] ?? 'block') === 'monitor' ? 'monitor' : 'block',
            'log' => !empty($in['log']),
            'include_manual' => !empty($in['include_manual']),
            'update_hours' => in_array((string)($in['update_hours'] ?? ''), ['1', '6', '24'], true) ? (string)$in['update_hours'] : '6',
            // 3.112.0: minimum confidence, protected destinations and services (validated by the policy model).
            'min_confidence' => in_array((string)($in['min_confidence'] ?? '0'), ['0', '25', '50', '75', '90', '100'], true) ? (string)($in['min_confidence'] ?? '0') : '0',
            'protect_networks' => array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', (string)($in['protect_networks'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: []))),
            'ports' => array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', (string)($in['ports'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: []))),
            'protocol' => in_array((string)($in['protocol'] ?? ''), ['tcp', 'udp', 'tcp/udp'], true) ? (string)$in['protocol'] : 'tcp/udp',
            'description' => 'Security Center IP reputation',
        ];
        if (!$feeds) {
            return ['ok' => false, 'error' => 'select at least one feed'];
        }
        if (!policy_valid_alias_name($comp['name'])) {
            return ['ok' => false, 'error' => 'the alias name must start with a letter and use letters, digits and underscores (at most 31)'];
        }
        foreach ($feeds as $slug) {
            $p = security_rep_feed_by_slug($slug);
            $d = $p ? security_rep_delivery_allowed($p) : ['ok' => false, 'reason' => 'unknown feed'];
            if (!$d['ok']) {
                return ['ok' => false, 'error' => ($p['name'] ?? $slug) . ': ' . $d['reason']];
            }
        }
        $v = policy_validate_content(['variables' => [], 'components' => [$comp]]);
        if (!$v['ok']) {
            return ['ok' => false, 'error' => implode('; ', $v['errors'])];
        }
        $t = db()->prepare('SELECT id FROM policy_templates WHERE name = ?');
        $t->execute([$name]);
        $tid = (int)$t->fetchColumn();
        if (!$tid) {
            $r = policy_template_create($name, 'Created by the Security Center IP reputation page.', ['variables' => [], 'components' => [$comp]]);
            if (!$r['ok']) {
                return ['ok' => false, 'error' => $r['error']];
            }
            audit_log('security.reputation.template', ['object_type' => 'policy_template', 'object_id' => (string)$r['id'], 'message' => "IP reputation template created: {$name}"]);
            return ['ok' => true, 'template_id' => $r['id'], 'revision_id' => $r['revision_id']];
        }
        $d = db()->prepare('SELECT id FROM policy_template_revisions WHERE template_id = ? AND status = "draft"');
        $d->execute([$tid]);
        $draft = (int)$d->fetchColumn();
        if (!$draft) {
            $latest = db()->prepare('SELECT id FROM policy_template_revisions WHERE template_id = ? ORDER BY revision DESC LIMIT 1');
            $latest->execute([$tid]);
            $r = policy_revision_create_draft($tid, null, (int)$latest->fetchColumn() ?: null);
            if (!$r['ok']) {
                return ['ok' => false, 'error' => $r['error']];
            }
            $draft = (int)$r['id'];
        }
        $rev = policy_revision_get($draft);
        $content = $rev['content_decoded'] ?? ['variables' => [], 'components' => []];
        $content['components'] = array_values(array_filter((array)$content['components'], fn($c) => ($c['key'] ?? '') !== 'ip_reputation'));
        $content['components'][] = $comp;
        $u = policy_revision_update_draft($draft, $content, 'Updated from the Security Center IP reputation page');
        if (!$u['ok']) {
            return ['ok' => false, 'error' => implode('; ', $u['errors'])];
        }
        audit_log('security.reputation.template', ['object_type' => 'policy_template', 'object_id' => (string)$tid, 'message' => "IP reputation draft updated: {$name}"]);
        return ['ok' => true, 'template_id' => $tid, 'revision_id' => $draft];
    }
}
