<?php
/**
 * Security Center DNS filtering (3.106.0, roadmap seccenter.dns_protection).
 *
 * Blocks look-ups of malicious domains with an OPNsense Unbound DNS blocklist policy (policy component dns_blocklist,
 * rendered in inc/policy/render.php). Three sources:
 *   - OPNsense's own blocklist catalogue: each firewall downloads these lists directly from their publishers, so
 *     OPNManager does not redistribute them. The catalogue below is the security-relevant subset of OPNsense's
 *     dnsbl/blocklist "type" options (OPNsense/Unbound/Unbound.xml), with the publishers' licences.
 *   - OPNManager domain feeds: custom or customer feeds with domain data, served to the firewall from a tokenised URL
 *     (api/security_rep_list.php) like the IP reputation list. Built-in feeds whose terms do not clearly allow
 *     re-serving are refused, as for IP reputation.
 *   - Domains to block and to allow, entered with the policy.
 *
 * abuse.ch URLhaus and ThreatFox host files are not offered as built-in feeds: since 21 October 2026 they need a
 * per-account Auth-Key and their terms limit commercial use and do not cover re-serving to customers' firewalls.
 * Add one as a customer feed with that customer's own key if their terms allow it.
 */

require_once __DIR__ . '/feeds.php';
require_once __DIR__ . '/reputation.php';

if (!function_exists('security_dns_list_catalog')) {
    /**
     * OPNsense blocklist keys offered for DNS filtering: key => [label, group, description, recommended].
     * Hagezi lists are GPL-3.0 (https://github.com/hagezi/dns-blocklists); the firewall fetches them itself.
     */
    function security_dns_list_catalog(): array
    {
        return [
            'hgz013' => ['Threat Intelligence Feeds - Mini', 'Threats', 'Hagezi: malware, phishing, command-and-control and scam domains; the smallest edition, for firewalls with little memory.', false],
            'hgz012' => ['Threat Intelligence Feeds - Medium', 'Threats', 'Hagezi: the medium edition of the threat list. A good default for most firewalls.', true],
            'hgz011' => ['Threat Intelligence Feeds (full)', 'Threats', 'Hagezi: the complete threat list. Needs more memory on the firewall.', false],
            'nac'    => ['NetAPI - Compromised Domains', 'Threats', 'Domains known to be compromised.', false],
            'hgz017' => ['Badware Hoster blocking', 'Threats', 'Hagezi: hosting providers that knowingly host malware and phishing.', false],
            'hgz009' => ['Fake - scams and fakes', 'Threats', 'Hagezi: fake shops, scams and fraud sites.', false],
            'hgz016' => ['Dynamic DNS blocking', 'Policy', 'Hagezi: dynamic DNS domains often abused by malware. Can block legitimate remote-access services.', false],
            'hgz014' => ['DoH/VPN/TOR/Proxy bypass', 'Policy', 'Hagezi: encrypted DNS, VPN and proxy services used to get around DNS filtering. Can block legitimate VPN clients.', false],
            'hgz019' => ['Gambling', 'Policy', 'Hagezi: gambling sites (acceptable-use policy, not security).', false],
            'hgz002' => ['Multi NORMAL - ads and tracking', 'Ads and tracking', 'Hagezi: ads, tracking and some malware; relaxed and balanced.', false],
        ];
    }

    /**
     * Names that must always resolve on a managed firewall: the OPNManager server the agent checks in to. Added to
     * every DNS filtering policy's allow list (so no list, including OPNsense's own, can block it) and removed from
     * served lists.
     */
    function security_dns_protected_domains(): array
    {
        $out = [];
        $url = function_exists('opnmgr_server_url') ? (string)opnmgr_server_url() : '';
        $host = strtolower((string)parse_url($url, PHP_URL_HOST));
        if ($host !== '' && !filter_var($host, FILTER_VALIDATE_IP) && security_feed_normalize_domain($host)['ok']) {
            $out[] = $host;
        }
        return $out;
    }

    /** Recommended starting set. */
    function security_dns_recommended_lists(): array
    {
        return array_keys(array_filter(security_dns_list_catalog(), fn($l) => $l[3]));
    }

    /** Whether a feed may be served to firewalls as a DNS blocklist. */
    function security_dns_feed_delivery(array $p): array
    {
        if ($p['list_kind'] !== 'block') { return ['ok' => false, 'reason' => 'it is an allow list']; }
        if (!in_array('domain', security_feed_types($p), true)) { return ['ok' => false, 'reason' => 'it has no domain data']; }
        if (!(int)$p['enabled']) { return ['ok' => false, 'reason' => 'it is turned off']; }
        if ($p['redistribution'] === 'allowed' || !(int)$p['builtin'] || $p['customer_id'] !== null || !empty($p['redistribution_confirmed_at'])) {
            return ['ok' => true, 'reason' => ''];
        }
        return ['ok' => false, 'reason' => 'its terms do not clearly allow serving it to firewalls'];
    }

    /** Domain feeds the DNS page can offer, with their state. */
    function security_dns_feeds(): array
    {
        $out = [];
        foreach (db()->query("SELECT * FROM security_feed_providers WHERE list_kind = 'block' AND FIND_IN_SET('domain', data_types) ORDER BY name")->fetchAll(PDO::FETCH_ASSOC) as $p) {
            if ($p['customer_id'] !== null && function_exists('scope_can_customer') && !scope_can_customer((int)$p['customer_id'])) { continue; }
            $p['delivery'] = security_dns_feed_delivery($p);
            $out[] = $p;
        }
        return $out;
    }

    /**
     * The domain list served to one firewall for a dns_blocklist component: the selected domain feeds' current data,
     * minus allow-list domains (the policy's own allow list is also applied by Unbound).
     * @return array{entries:string[], feeds:array, excluded_feeds:array}
     */
    function security_dns_compose(int $firewallId, array $component): array
    {
        $cs = db()->prepare('SELECT customer_id FROM firewalls WHERE id = ?');
        $cs->execute([$firewallId]);
        $cust = $cs->fetchColumn();
        $cust = $cust === false || $cust === null ? null : (int)$cust;
        $set = []; $feeds = []; $excluded = [];
        foreach ((array)($component['feeds'] ?? []) as $slug) {
            $p = security_rep_feed_by_slug((string)$slug);
            if (!$p) { $excluded[] = ['feed' => (string)$slug, 'reason' => 'unknown feed']; continue; }
            if ($p['customer_id'] !== null && (int)$p['customer_id'] !== $cust) { $excluded[] = ['feed' => $p['name'], 'reason' => 'belongs to another customer']; continue; }
            $d = security_dns_feed_delivery($p);
            if (!$d['ok']) { $excluded[] = ['feed' => $p['name'], 'reason' => $d['reason']]; continue; }
            $eff = security_feed_effective($p);
            if ($eff['reason'] !== '') { $excluded[] = ['feed' => $p['name'], 'reason' => $eff['reason']]; continue; }
            $n = 0;
            foreach (array_keys($eff['entries']) as $e) {
                if (!str_contains($e, '/') && !str_contains($e, ':') && security_feed_normalize_domain($e)['ok']) { $set[$e] = true; $n++; }
            }
            $feeds[] = ['feed' => $p['name'], 'version' => $eff['version'], 'entries' => $n];
        }
        foreach (array_merge((array)($component['allow_domains'] ?? []), security_dns_protected_domains()) as $a) {
            $a = strtolower((string)$a);
            foreach (array_keys($set) as $e) {
                if ($e === $a || str_ends_with($e, '.' . $a)) { unset($set[$e]); }
            }
        }
        foreach (security_dns_protected_domains() as $ph) {
            foreach (array_keys($set) as $e) {
                if (str_ends_with($ph, '.' . $e)) { unset($set[$e]); }   // a listed parent domain of the manager
            }
        }
        $entries = array_keys($set);
        sort($entries);
        return ['entries' => $entries, 'feeds' => $feeds, 'excluded_feeds' => $excluded];
    }

    /** Save the DNS filtering component into its template draft (created on first use). */
    function security_dns_save_template(array $in, string $actor): array
    {
        $name = trim((string)($in['template_name'] ?? 'Security Center: DNS filtering')) ?: 'Security Center: DNS filtering';
        $split = fn($v) => array_values(array_filter(array_map('trim', is_array($v) ? $v : preg_split('/[\s,]+/', (string)$v))));
        $comp = [
            'key' => 'dns_filtering', 'type' => 'dns_blocklist',
            'lists' => array_values(array_intersect(array_map('strval', (array)($in['lists'] ?? [])), array_keys(security_dns_list_catalog()))),
            'feeds' => array_values(array_filter(array_map('strval', (array)($in['feeds'] ?? [])))),
            'block_domains' => $split($in['block_domains'] ?? ''),
            'allow_domains' => $split($in['allow_domains'] ?? ''),
            'source_nets' => $split($in['source_nets'] ?? ''),
            'nxdomain' => !empty($in['nxdomain']),
            'description' => 'Security Center DNS filtering',
        ];
        if (!$comp['lists'] && !$comp['feeds'] && !$comp['block_domains']) { return ['ok' => false, 'error' => 'choose at least one blocklist, feed or blocked domain']; }
        foreach (['block_domains' => 'blocked domain', 'allow_domains' => 'allowed domain'] as $f => $what) {
            if (count($comp[$f]) > 64) { return ['ok' => false, 'error' => "at most 64 {$what}s (use a custom feed for longer lists)"]; }
            foreach ($comp[$f] as $d) {
                $n = security_feed_normalize_domain($d);
                if (!$n['ok']) { return ['ok' => false, 'error' => "{$what} '{$d}': {$n['reason']}"]; }
            }
        }
        foreach ($comp['source_nets'] as $n) {
            if (!policy_valid_ip($n) && !policy_valid_cidr($n)) { return ['ok' => false, 'error' => "client network '{$n}' is not an address or network-aligned CIDR"]; }
        }
        foreach ($comp['feeds'] as $slug) {
            $p = security_rep_feed_by_slug($slug);
            $d = $p ? security_dns_feed_delivery($p) : ['ok' => false, 'reason' => 'unknown feed'];
            if (!$d['ok']) { return ['ok' => false, 'error' => ($p['name'] ?? $slug) . ': ' . $d['reason']]; }
        }
        $v = policy_validate_content(['variables' => [], 'components' => [$comp]]);
        if (!$v['ok']) { return ['ok' => false, 'error' => implode('; ', $v['errors'])]; }
        $t = db()->prepare('SELECT id FROM policy_templates WHERE name = ?');
        $t->execute([$name]);
        $tid = (int)$t->fetchColumn();
        if (!$tid) {
            $r = policy_template_create($name, 'Created by the Security Center DNS filtering page.', ['variables' => [], 'components' => [$comp]]);
            if (!$r['ok']) { return ['ok' => false, 'error' => $r['error']]; }
            audit_log('security.dns.template', ['object_type' => 'policy_template', 'object_id' => (string)$r['id'], 'message' => "DNS filtering template created: {$name}"]);
            return ['ok' => true, 'template_id' => (int)$r['id'], 'revision_id' => (int)$r['revision_id']];
        }
        $d = db()->prepare('SELECT id FROM policy_template_revisions WHERE template_id = ? AND status = "draft"');
        $d->execute([$tid]);
        $draft = (int)$d->fetchColumn();
        if (!$draft) {
            $latest = db()->prepare('SELECT id FROM policy_template_revisions WHERE template_id = ? ORDER BY revision DESC LIMIT 1');
            $latest->execute([$tid]);
            $r = policy_revision_create_draft($tid, null, (int)$latest->fetchColumn() ?: null);
            if (!$r['ok']) { return ['ok' => false, 'error' => $r['error']]; }
            $draft = (int)$r['id'];
        }
        $rev = policy_revision_get($draft);
        $content = $rev['content_decoded'] ?? ['variables' => [], 'components' => []];
        $content['components'] = array_values(array_filter((array)$content['components'], fn($c) => ($c['key'] ?? '') !== 'dns_filtering'));
        $content['components'][] = $comp;
        $u = policy_revision_update_draft($draft, $content, 'Updated from the Security Center DNS filtering page');
        if (!$u['ok']) { return ['ok' => false, 'error' => implode('; ', $u['errors'])]; }
        return ['ok' => true, 'template_id' => $tid, 'revision_id' => $draft];
    }

    /**
     * One step from the DNS filtering page: save and publish the template, assign it to the firewalls or customer, and
     * plan the deployment (still to be reviewed and approved; nothing reaches a firewall from this call).
     * @return array{ok:bool, error:string, deployment_id:int}
     */
    function security_dns_protect(array $in, string $actor): array
    {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'deployment_id' => 0];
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
        $t = security_dns_save_template($in, $actor);
        if (!$t['ok']) { return $fail(ucfirst($t['error'])); }
        $pub = policy_revision_publish((int)$t['revision_id']);
        if (!$pub['ok']) { return $fail(implode('; ', (array)($pub['errors'] ?? ['The template could not be published']))); }
        $tid = (int)$t['template_id'];
        $rid = (int)$t['revision_id'];
        $scopes = $cust > 0 ? [['customer', $cust]] : array_map(fn($f) => ['firewall', $f], $fws);
        foreach ($scopes as [$type, $id]) {
            db()->prepare('UPDATE policy_assignments SET is_active = 0 WHERE template_id = ? AND scope_type = ? AND scope_id = ? AND is_active = 1')->execute([$tid, $type, $id]);
            $a = policy_assignment_create($tid, $rid, $type, $id);
            if (!$a['ok']) { return $fail($a['error']); }
        }
        $labels = array_map(fn($k) => security_dns_list_catalog()[$k][0] ?? $k, array_values(array_intersect((array)($in['lists'] ?? []), array_keys(security_dns_list_catalog()))));
        $d = policy_deployment_create($rid, $fws, 'DNS filtering: ' . ($labels ? implode(', ', $labels) : 'custom lists'));
        if (!$d['ok']) { return $fail($d['error']); }
        audit_log('security.dns.protect', ['object_type' => 'policy_deployment', 'object_id' => (string)$d['id'],
            'message' => 'DNS filtering planned for ' . count($fws) . ' firewall(s)', 'metadata' => ['lists' => $in['lists'] ?? [], 'feeds' => $in['feeds'] ?? [], 'firewalls' => $fws]]);
        return ['ok' => true, 'error' => '', 'deployment_id' => (int)$d['id']];
    }
}
