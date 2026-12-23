<?php
/**
 * Internet exposure and risk scoring (3.99.0). See database/migrations/0048_exposure_scoring.sql for the model.
 *
 *   exposure_checks()            the catalog: weight, category, what it means, how to fix it, where to fix it
 *   exposure_assess($fwId)       assess one firewall now (deterministic, no network access, no AI)
 *   exposure_store($fwId)        assess and record the result in the history
 *   exposure_band($score)        Low 0-19 / Guarded 20-39 / Elevated 40-59 / High 60-79 / Critical 80-100
 *
 * A check either finds something (points = its weight, or weight x count up to its cap), finds nothing (0), or cannot
 * be made (unknown: a share of its weight, setting exposure_unknown_share, default 50%). Unknown is never safe.
 * Accepted risks (reason, owner, optional expiry) are listed but score 0 while they are in force.
 */

require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../vpn/wireguard.php';

if (!function_exists('exposure_checks')) {
    function exposure_checks(): array
    {
        $c = fn(int $w, string $cat, string $title, string $fix, string $where, int $cap = 0, string $source = 'config') =>
            ['weight' => $w, 'cap' => $cap ?: $w, 'category' => $cat, 'title' => $title, 'remediation' => $fix, 'action' => $where, 'source' => $source];
        return [
            'port_forward_sensitive' => $c(15, 'Published services', 'Sensitive services published to the whole internet',
                'Close the port forward or restrict its source addresses; reach the service over a VPN instead (VPN tab).', 'firewall', 45),
            'port_forward_any'       => $c(4, 'Published services', 'Port forwards open to any source address',
                'Restrict each forward to the addresses that need it, or publish through a reverse proxy.', 'firewall', 20),
            'wan_unrestricted_rule'  => $c(25, 'Firewall rules', 'A rule on the internet interface allows everything',
                'Replace the any-to-any pass rule on the WAN with rules for the specific services that need it.', 'firewall'),
            'mgmt_exposed'           => $c(25, 'Management', 'Firewall management reachable from the whole internet',
                'Restrict GUI and SSH to known addresses (security profile "Restrict firewall management") or reach it over a VPN.', 'profiles'),
            'webgui_http'            => $c(10, 'Encryption', 'The web GUI uses plain HTTP',
                'Switch the GUI to HTTPS (System > Settings > Administration).', 'firewall'),
            'ssh_root_password'      => $c(8, 'Management', 'SSH allows root login with a password',
                'Use keys only, and disable root login with a password (System > Settings > Administration).', 'firewall'),
            'upnp_enabled'           => $c(10, 'Firewall rules', 'UPnP lets devices open ports on their own',
                'Turn UPnP off (security profile protection "Turn off UPnP", in Enhanced and Strict) unless a documented need exists; if it must stay, limit it to specific hosts.', 'profiles'),
            'no_remote_syslog'       => $c(3, 'Logging', 'No remote log destination',
                'Send logs to a remote syslog server so evidence survives the firewall (security profile protection "Send logs to a remote server").', 'profiles'),
            'no_reputation'          => $c(12, 'Missing protection', 'No IP reputation blocking',
                'Deploy a security profile (Standard or stronger) to the firewall.', 'profiles', 0, 'controls'),
            'no_profile'             => $c(5, 'Missing protection', 'No security profile applies',
                'Assign and deploy a security profile; Enhanced is recommended for most businesses.', 'profiles', 0, 'controls'),
            'protection_not_applied' => $c(6, 'Missing protection', 'Assigned protections are not applied',
                'Deploy the pending security profile change, or resolve its drift.', 'profiles', 0, 'controls'),
            'emergency_not_ready'    => $c(3, 'Incident response', 'Emergency blocking is not ready',
                'Deploy a security profile with "Emergency blocking ready".', 'profiles', 0, 'controls'),
            'feeds_outdated'         => $c(6, 'Missing protection', 'Threat-intelligence feeds in use are outdated or failing',
                'Check the feeds under Threat intelligence; a stale list stops protecting against new threats.', 'feeds', 0, 'controls'),
            'updates_available'      => $c(8, 'Maintenance', 'Firmware updates are available',
                'Install the pending updates (Fleet updates).', 'updates', 0, 'telemetry'),
            'unsupported_version'    => $c(20, 'Maintenance', 'The firewall runs a release that no longer receives security fixes',
                'Upgrade to a supported major release.', 'updates', 0, 'telemetry'),
            'backup_stale'           => $c(8, 'Resilience', 'No recent configuration backup',
                'Check the backup schedule and the agent; the newest backup is older than 7 days.', 'backups', 0, 'telemetry'),
            'drift_unacknowledged'   => $c(5, 'Change control', 'Configuration changed outside OPNManager and was not reviewed',
                'Review and acknowledge (or roll back) the drift (Configuration drift).', 'drift', 0, 'telemetry'),
            'cert_expiring'          => $c(5, 'Encryption', 'A certificate in use expires within 14 days',
                'Renew the certificate before it expires.', 'firewall', 0, 'telemetry'),
        ];
    }

    function exposure_band(int $score): string
    {
        return $score >= 80 ? 'Critical' : ($score >= 60 ? 'High' : ($score >= 40 ? 'Elevated' : ($score >= 20 ? 'Guarded' : 'Low')));
    }

    /** Weights in force: the catalog's, overridden by the exposure_weights setting (0..100 each). */
    function exposure_weights(): array
    {
        $over = json_decode((string)(db()->query("SELECT value FROM settings WHERE name = 'exposure_weights'")->fetchColumn() ?: '{}'), true) ?: [];
        $out = [];
        foreach (exposure_checks() as $k => $c) {
            $w = isset($over[$k]) && is_numeric($over[$k]) ? max(0, min(100, (int)$over[$k])) : $c['weight'];
            $out[$k] = ['weight' => $w, 'cap' => $c['cap'] === $c['weight'] ? $w : (int)round($c['cap'] * ($c['weight'] ? $w / $c['weight'] : 0))];
        }
        return $out;
    }

    /**
     * Sensitive ports for "published to the internet": protocols that are unsafe to expose to everyone (cleartext or
     * routinely attacked): FTP, SSH, Telnet, RPC, SMB, RDP, VNC and databases.
     *
     * 3.103.2: web consoles that run over HTTPS with their own login (Proxmox on 8006, Webmin on 10000) are no longer
     * in this list. Operators publish them deliberately, and the maintainer reported the "sensitive services" finding
     * for them as wrong. A forward to them still counts as a port forward open to any source (port_forward_any).
     */
    function exposure_sensitive_ports(): array
    {
        return ['21' => 'FTP', 'ftp' => 'FTP', '22' => 'SSH', 'ssh' => 'SSH', '23' => 'Telnet', 'telnet' => 'Telnet', '135' => 'RPC', '139' => 'SMB',
                '445' => 'SMB', 'microsoft-ds' => 'SMB', '1433' => 'SQL Server', '3306' => 'MySQL', '3389' => 'RDP', 'ms-wbt-server' => 'RDP',
                '5432' => 'PostgreSQL', '5900' => 'VNC', '6379' => 'Redis', '9200' => 'Elasticsearch', '27017' => 'MongoDB'];
    }

    /** Which sensitive services a destination port specification touches (single port, name or range). */
    function exposure_port_hits(string $spec): array
    {
        $spec = strtolower(trim($spec));
        $hits = [];
        foreach (exposure_sensitive_ports() as $p => $name) {
            $p = (string)$p;   // numeric keys such as '3389' become integers in PHP arrays
            if ($spec === $p) { $hits[$name] = true; }
            elseif (preg_match('/^(\d+)[-:](\d+)$/', $spec, $m) && ctype_digit($p) && (int)$p >= (int)$m[1] && (int)$p <= (int)$m[2]) { $hits[$name] = true; }
        }
        return array_keys($hits);
    }

    /** Config-based checks from the newest backup. @return array{ok:bool, results:array<string,array{count:int, evidence:string[]}>} */
    function exposure_config_checks(string $xml): array
    {
        $doc = policy_dom_load($xml);
        if (!$doc) {
            return ['ok' => false, 'results' => []];
        }
        $x = new DOMXPath($doc);
        $t = fn(string $q, ?DOMNode $n = null) => trim((string)($x->query($q, $n)->item(0)?->textContent ?? ''));
        $r = array_fill_keys(['port_forward_sensitive', 'port_forward_any', 'wan_unrestricted_rule', 'mgmt_exposed', 'webgui_http',
                              'ssh_root_password', 'upnp_enabled', 'no_remote_syslog'], ['count' => 0, 'evidence' => []]);
        $add = function (string $k, string $ev) use (&$r) { $r[$k]['count']++; $r[$k]['evidence'][] = $ev; };
        $isAny = function (?DOMElement $ep) use ($x): bool {
            if (!$ep) { return true; }
            if ($x->query('any', $ep)->length) { return true; }
            $net = trim((string)($x->query('network', $ep)->item(0)?->textContent ?? ''));
            $addr = trim((string)($x->query('address', $ep)->item(0)?->textContent ?? ''));
            return ($net === '' || $net === 'any') && $addr === '';
        };
        // Filter rules on the WAN (MVC and legacy).
        $rules = [];
        foreach ($x->query('//OPNsense/Firewall/Filter/rules/rule') as $n) {
            $rules[] = ['enabled' => $t('enabled', $n) !== '0', 'action' => $t('action', $n), 'if' => $t('interface', $n), 'src' => $t('source_net', $n) ?: 'any',
                        'proto' => strtolower($t('protocol', $n) ?: 'any'),
                        'dst' => $t('destination_net', $n) ?: 'any', 'port' => $t('destination_port', $n), 'descr' => $t('description', $n)];
        }
        foreach ($x->query('/*/filter/rule') as $n) {
            $src = $x->query('source', $n)->item(0);
            $dst = $x->query('destination', $n)->item(0);
            $rules[] = ['enabled' => !$x->query('disabled', $n)->length, 'action' => $t('type', $n) ?: 'pass', 'if' => $t('interface', $n),
                        'proto' => strtolower($t('protocol', $n) ?: 'any'),
                        'src' => $isAny($src) ? 'any' : ($t('source/network', $n) ?: $t('source/address', $n)),
                        'dst' => $isAny($dst) ? 'any' : ($t('destination/network', $n) ?: $t('destination/address', $n)),
                        'port' => $t('destination/port', $n), 'descr' => $t('descr', $n)];
        }
        // Port forwards (OPNsense nat/rule). A forward exposes something only if traffic may actually pass (3.101.4: a forward
        // whose filter association is "None" and that no WAN rule allows passes nothing, and was counted as exposed):
        //   associated-rule-id = "pass"            the forward passes its own traffic
        //   associated-rule-id = <id>              the linked filter rule, if it is enabled
        //   empty                                  an enabled WAN pass rule to the target (address, alias containing it, or any)
        $aliasHas = function (string $alias, string $ip) use ($x): bool {
            foreach ($x->query('//OPNsense/Firewall/Alias/aliases/alias | /*/aliases/alias') as $al) {
                if (strcasecmp(trim((string)$x->query('name', $al)->item(0)?->textContent), $alias) !== 0) { continue; }
                $content = (string)($x->query('content', $al)->item(0)?->textContent ?? $x->query('address', $al)->item(0)?->textContent ?? '');
                foreach (preg_split('/[\s,]+/', $content) ?: [] as $e) {
                    if ($e === $ip || (str_contains($e, '/') && function_exists('vpn_wg_overlaps') && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && vpn_wg_overlaps($e, $ip . '/32'))) { return true; }
                }
            }
            return false;
        };
        $services = [];
        $linked = [];
        foreach ($x->query('/*/filter/rule[associated-rule-id]') as $fr) {
            if (!$x->query('disabled', $fr)->length) { $linked[$t('associated-rule-id', $fr)] = true; }
        }
        foreach ($x->query('/*/nat/rule') as $n) {
            if ($t('disabled', $n) === '1' || $x->query('disabled', $n)->length && $t('disabled', $n) === '') { continue; }
            if ($t('nordr', $n) === '1') { continue; }   // "no redirect": an exception, not a forward
            $if = $t('interface', $n);
            if ($if !== '' && !str_contains($if, 'wan')) { continue; }
            if (!$isAny($x->query('source', $n)->item(0))) { continue; }
            $target = $t('target', $n);
            $lport = $t('local-port', $n);
            $assoc = $t('associated-rule-id', $n);
            // 26.x keeps "Pass" in its own field; older layouts use associated-rule-id = "pass".
            $passes = $assoc === 'pass' || in_array(strtolower($t('pass', $n)), ['1', 'pass', 'yes'], true) || ($assoc !== '' && isset($linked[$assoc]));
            if (!$passes && $assoc === '') {
                foreach ($rules as $rl) {
                    if (!$rl['enabled'] || $rl['action'] !== 'pass' || !preg_match('/(^|,)wan(,|$)/', $rl['if'])) { continue; }
                    // From anyone, and for the forward's protocol: a ping-only rule or one for a single source address
                    // does not open a forward to the internet.
                    if ($rl['src'] !== 'any') { continue; }
                    $fp = strtolower($t('protocol', $n) ?: 'tcp');
                    if (!in_array($rl['proto'], ['any', 'tcp/udp'], true) && !in_array($rl['proto'], explode('/', $fp), true)) { continue; }
                    $inNet = $target !== '' && filter_var($target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
                             && (policy_valid_cidr($rl['dst']) || policy_valid_ip($rl['dst'])) && vpn_wg_overlaps(str_contains($rl['dst'], '/') ? $rl['dst'] : $rl['dst'] . '/32', $target . '/32');
                    $dstOk = $rl['dst'] === 'any' || $rl['dst'] === $target || $inNet || ($target !== '' && $aliasHas($rl['dst'], $target));
                    $portOk = $rl['port'] === '' || $lport === '' || $rl['port'] === $lport || $rl['port'] === $t('destination/port', $n);
                    if ($dstOk && $portOk) { $passes = true; break; }
                }
            }
            if (!$passes) { continue; }
            $port = $t('destination/port', $n);
            $label = ($port !== '' ? $port : 'any port') . '/' . ($t('protocol', $n) ?: 'any') . ' to ' . ($target ?: '?');
            $svc = exposure_port_hits($port);
            $services[] = ['port' => $port, 'protocol' => $t('protocol', $n) ?: 'any', 'target' => $target, 'sensitive' => $svc,
                           'description' => mb_substr($t('descr', $n), 0, 80)];
            if ($svc) { $add('port_forward_sensitive', implode(', ', $svc) . " ({$label})"); }
            else { $add('port_forward_any', $label); }
        }
        $webPort = $t('/*/system/webgui/port') ?: ($t('/*/system/webgui/protocol') === 'http' ? '80' : '443');
        $sshPort = $t('/*/system/ssh/port') ?: '22';
        // Listening on the WAN: no interface list means every interface.
        $onWan = fn(string $list) => $list === '' || (bool)preg_match('/(^|,)wan(,|$)/', $list);
        $guiOnWan = $onWan($t('/*/system/webgui/interfaces'));
        $sshOnWan = in_array($t('/*/system/ssh/enabled'), ['enabled', '1'], true) && $onWan($t('/*/system/ssh/interfaces'));
        $portNames = ['http' => '80', 'https' => '443', 'ssh' => '22'];
        // A reverse proxy only matters when it is switched on (3.101.4: an installed but disabled HAProxy added a caveat).
        $proxy = $x->query('//OPNsense/HAProxy/general[enabled="1"] | //OPNsense/Nginx/general[enabled="1"] | //Pischem/caddy/general[enabled="1"] | //OPNsense/caddy/general[enabled="1"]')->length > 0;
        foreach ($rules as $rl) {
            if (!$rl['enabled'] || $rl['action'] !== 'pass' || !preg_match('/(^|,)wan(,|$)/', $rl['if']) || $rl['src'] !== 'any') { continue; }
            $label = mb_substr($rl['descr'] ?: 'unnamed rule', 0, 80);
            // ICMP-only (ping) and similar narrow protocols are not "everything".
            $tcp = in_array($rl['proto'], ['any', 'tcp', 'tcp/udp'], true);
            if ($rl['dst'] === 'any' && $rl['port'] === '' && $rl['proto'] === 'any') {
                $add('wan_unrestricted_rule', $label);
                continue;
            }
            $toSelf = in_array(strtolower($rl['dst']), ['(self)', 'wanip', 'self', 'this firewall'], true) || $rl['dst'] === 'any';
            if ($tcp && $toSelf) {
                $port = $portNames[strtolower($rl['port'])] ?? $rl['port'];
                $what = [];
                if ($guiOnWan && ($port === '' || $port === $webPort)) { $what[] = "the web GUI (port {$webPort})"; }
                if ($sshOnWan && ($port === '' || $port === $sshPort)) { $what[] = "SSH (port {$sshPort})"; }
                if ($what) {
                    $add('mgmt_exposed', implode(' and ', $what) . " by rule '{$label}'" . ($proxy && $port !== '' ? ' (a reverse proxy is also configured: check whether the rule is for it)' : ''));
                }
            }
        }
        if ($t('/*/system/webgui/protocol') === 'http') {
            $add('webgui_http', 'system/webgui/protocol = http');
        }
        $sshOn = in_array($t('/*/system/ssh/enabled'), ['enabled', '1'], true);
        if ($sshOn && $t('/*/system/ssh/permitrootlogin') === '1' && $t('/*/system/ssh/passwordauth') === '1') {
            $sshIfs = $t('/*/system/ssh/interfaces');
            $add('ssh_root_password', 'SSH enabled, root login and password authentication allowed'
                 . ($sshIfs !== '' && !$sshOnWan ? " (listening on {$sshIfs} only, not the WAN)" : ''));
        }
        $upnp = $x->query('//miniupnpd/enable | //OPNsense/miniupnpd/general/enabled | //installedpackages/miniupnpd/config/enable');
        foreach ($upnp as $u) { if (in_array(trim($u->textContent), ['1', 'on', 'yes'], true)) { $add('upnp_enabled', 'miniupnpd enabled'); break; } }
        $syslog = $x->query('//OPNsense/Syslog/destinations/destination[enabled="1"]')->length + (int)($t('/*/syslog/remoteserver') !== '');
        if ($syslog === 0) {
            $add('no_remote_syslog', 'No enabled remote syslog destination');
        }
        // 3.113.0: inventory of published services, each with what restricts it on the firewall: an OPNManager country
        // restriction (block rule whose source is an OPNMGR_GEO list), VPN-only (an OPNManager block-from-any rule for
        // the service), or nothing. Read from the configuration, so it describes what is applied, not what is planned.
        $portAliasHas = function (string $alias, string $port) use ($x): bool {
            foreach ($x->query('//OPNsense/Firewall/Alias/aliases/alias | /*/aliases/alias') as $al) {
                if (strcasecmp(trim((string)$x->query('name', $al)->item(0)?->textContent), $alias) !== 0) { continue; }
                $content = (string)($x->query('content', $al)->item(0)?->textContent ?? $x->query('address', $al)->item(0)?->textContent ?? '');
                foreach (preg_split('/[\s,]+/', $content) ?: [] as $e) {
                    if ($e === $port) { return true; }
                    if (preg_match('/^(\d+)[:-](\d+)$/', $e, $m) && ctype_digit($port) && (int)$port >= (int)$m[1] && (int)$port <= (int)$m[2]) { return true; }
                }
            }
            return false;
        };
        foreach ($services as &$sv) {
            $sv['restriction'] = null;
            foreach ($rules as $rl) {
                if (!$rl['enabled'] || $rl['action'] !== 'block' || !preg_match('/(^|,)wan(,|$)/', $rl['if']) || !str_contains($rl['descr'], '[opnmgr:')) { continue; }
                $portHit = $rl['port'] === '' || $rl['port'] === $sv['port'] || ($sv['port'] !== '' && $portAliasHas($rl['port'], $sv['port']));
                $dstHit = $rl['dst'] === 'any' || $rl['dst'] === $sv['target'] || ($sv['target'] !== '' && $aliasHas($rl['dst'], $sv['target']));
                if (!$portHit || !$dstHit) { continue; }
                if (stripos($rl['src'], 'OPNMGR_GEO') === 0) { $sv['restriction'] = 'country'; }
                elseif ($rl['src'] === 'any' && str_contains($rl['descr'], 'VPN only')) { $sv['restriction'] = 'vpn_only'; break; }
            }
        }
        unset($sv);
        return ['ok' => true, 'results' => $r, 'services' => $services];
    }

    /** Checks from OPNManager's own records (protections, feeds, updates, backups, drift, certificates). */
    function exposure_record_checks(array $fw, array $base): array
    {
        $id = (int)$fw['id'];
        $r = [];
        $set = function (string $k, ?int $count, string $ev = '') use (&$r) {
            $r[$k] = $count === null ? null : ['count' => $count, 'evidence' => $count && $ev !== '' ? [$ev] : []];
        };
        // Protections: what applies to the firewall through policy assignments, and whether it is in place.
        $res = policy_resolve_for_firewall($fw);
        $types = [];
        $states = [];
        foreach ($res['effective'] as $tid => $e) {
            if (isset(policy_active_exceptions($id, $tid)['*'])) { continue; }
            $rev = policy_revision_get($e['revision_id']);
            foreach ($rev['content_decoded']['components'] ?? [] as $c) { $types[$c['type']] = $tid; }
            $st = db()->prepare('SELECT compliance FROM policy_firewall_state WHERE firewall_id = ? AND template_id = ?');
            $st->execute([$id, $tid]);
            $states[$tid] = (string)($st->fetchColumn() ?: 'unknown');
        }
        $profiles = db()->query("SELECT template_id FROM security_profiles WHERE is_retired = 0")->fetchAll(PDO::FETCH_COLUMN);
        $hasProfile = (bool)array_intersect(array_map('intval', $profiles), array_keys($states));
        $set('no_profile', $hasProfile ? 0 : 1, 'No security profile is assigned to this firewall');
        $set('no_reputation', isset($types['ip_reputation']) ? 0 : 1, 'No IP reputation component applies to this firewall');
        $notApplied = array_filter($states, fn($s) => in_array($s, ['pending', 'drifted', 'invalid', 'conflict'], true));
        $set('protection_not_applied', count($notApplied) ? 1 : 0, count($notApplied) . ' assigned template(s) pending, drifted or invalid');
        if (isset($types['emergency_table']) && ($states[$types['emergency_table']] ?? '') === 'compliant') {
            $set('emergency_not_ready', 0);
        } else {
            $set('emergency_not_ready', 1, isset($types['emergency_table']) ? 'Assigned but not applied' : 'Not part of the assigned protections');
        }
        // Feeds the reputation protection uses.
        if (isset($types['ip_reputation'])) {
            $bad = db()->query("SELECT name FROM security_feed_providers WHERE enabled = 1 AND list_kind = 'block'
                                 AND (last_success_at IS NULL OR last_success_at < DATE_SUB(NOW(), INTERVAL GREATEST(stale_after_hours, 1) HOUR) OR consecutive_failures >= 3)")
                       ->fetchAll(PDO::FETCH_COLUMN);
            $set('feeds_outdated', $bad ? 1 : 0, 'Outdated or failing: ' . implode(', ', $bad));
        } else {
            $set('feeds_outdated', 0);
        }
        // Telemetry: only trusted while the agent is checking in.
        $fresh = $fw['last_checkin'] && strtotime((string)$fw['last_checkin']) > time() - 86400;
        if ($fresh) {
            $set('updates_available', (int)$fw['updates_available'] ? 1 : 0, 'Available: ' . ($fw['available_version'] ?: 'yes'));
            $ver = (string)($fw['current_version'] ?: $fw['version'] ?? '');
            if (preg_match('/^(\d{2})\.(\d+)/', $ver, $m)) {
                $set('unsupported_version', (int)$m[1] < (int)date('y') - 1 ? 1 : 0, "Running {$ver}");
            } else {
                $set('unsupported_version', null);
            }
            // in_use is reported as "yes"/"no" (or a service name): "no" means not in use (3.101.4: it was counted).
            $cq = db()->prepare("SELECT name, not_after FROM firewall_certificates WHERE firewall_id = ? AND in_use IS NOT NULL AND in_use <> ''
                                   AND LOWER(in_use) NOT IN ('no', '0', 'false', 'unused')
                                   AND not_after IS NOT NULL AND not_after < DATE_ADD(NOW(), INTERVAL 14 DAY) ORDER BY not_after LIMIT 3");
            $cq->execute([$id]);
            $certs = $cq->fetchAll(PDO::FETCH_ASSOC);
            $set('cert_expiring', $certs ? 1 : 0, implode(', ', array_map(fn($c) => "{$c['name']} ({$c['not_after']})", $certs)));
        } else {
            foreach (['updates_available', 'unsupported_version', 'cert_expiring'] as $k) { $set($k, null); }
        }
        $last = $base['backup'] ?? null;
        if ($last) {
            $at = strtotime((string)($last['uploaded_at'] ?? $last['created_at']));
            $set('backup_stale', $at < time() - 7 * 86400 ? 1 : 0, 'Newest backup ' . date('Y-m-d', $at));
        } else {
            $set('backup_stale', null);
        }
        $dq = db()->prepare("SELECT COUNT(*) FROM config_drift WHERE firewall_id = ? AND acknowledged_at IS NULL AND status IN ('drifted', 'changed', 'detected')");
        try {
            $dq->execute([$id]);
            $n = (int)$dq->fetchColumn();
            $set('drift_unacknowledged', $n ? 1 : 0, "{$n} unreviewed change(s)");
        } catch (Throwable $e) {
            $set('drift_unacknowledged', null);
        }
        return $r;
    }

    function exposure_accepted(int $firewallId): array
    {
        $q = db()->prepare('SELECT * FROM exposure_accepted_risks WHERE firewall_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())');
        $q->execute([$firewallId]);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $a) { $out[$a['finding_key']] = $a; }
        return $out;
    }

    /**
     * Assess one firewall. @return array{score:int, band:string, coverage_pct:int, confidence:string, findings:array, unknown:array,
     *   accepted:array, clear:array, assessed_at:string}
     */
    function exposure_assess(int $firewallId): array
    {
        $fw = platform_firewall($firewallId);
        if (!$fw) {
            throw new InvalidArgumentException('firewall not found');
        }
        $checks = exposure_checks();
        $weights = exposure_weights();
        $shareRaw = db()->query("SELECT value FROM settings WHERE name = 'exposure_unknown_share'")->fetchColumn();
        $unknownShare = max(0, min(100, $shareRaw === false || $shareRaw === '' ? 50 : (int)$shareRaw)) / 100;   // 0 is a valid setting
        $base = policy_base_config($firewallId);
        $cfg = $base['ok'] ? exposure_config_checks($base['xml']) : ['ok' => false, 'results' => []];
        $results = $cfg['results'] + exposure_record_checks($fw, $base);
        $accepted = exposure_accepted($firewallId);
        $findings = $unknown = $acceptedOut = $clear = [];
        $score = 0.0;
        foreach ($checks as $k => $c) {
            $w = $weights[$k];
            $res = $results[$k] ?? null;
            if ($res === null) {
                $pts = round($w['weight'] * $unknownShare, 1);
                $why = $c['source'] === 'config' ? ($base['ok'] ? 'the configuration could not be read' : 'no usable configuration backup')
                     : ($c['source'] === 'telemetry' ? 'no recent agent check-in or data' : 'not available');
                $unknown[] = ['key' => $k, 'title' => $c['title'], 'category' => $c['category'], 'points' => $pts, 'why' => $why];
                $score += $pts;
                continue;
            }
            if ($res['count'] <= 0 || $w['weight'] === 0) {   // weight 0: an administrator chose not to count this check
                $clear[] = $k;
                continue;
            }
            $pts = (float)min($w['cap'], $w['weight'] * $res['count']);
            $row = ['key' => $k, 'title' => $c['title'], 'category' => $c['category'], 'points' => $pts, 'count' => $res['count'],
                    'evidence' => array_slice($res['evidence'], 0, 10), 'remediation' => $c['remediation'], 'action' => $c['action']];
            if (isset($accepted[$k])) {
                $acceptedOut[] = $row + ['accepted' => $accepted[$k]];
                continue;
            }
            $findings[] = $row;
            $score += $pts;
        }
        usort($findings, fn($a, $b) => $b['points'] <=> $a['points']);
        $total = count($checks);
        $coverage = (int)round(100 * ($total - count($unknown)) / $total);
        $fresh = $fw['last_checkin'] && strtotime((string)$fw['last_checkin']) > time() - 86400;
        $backupAge = $base['ok'] && !empty($base['backup']) ? time() - strtotime((string)($base['backup']['uploaded_at'] ?? $base['backup']['created_at'])) : null;
        $confidence = ($coverage >= 90 && $fresh && $backupAge !== null && $backupAge < 2 * 86400) ? 'high'
                    : (($coverage >= 60 && ($fresh || $backupAge !== null)) ? 'medium' : 'low');
        $s = (int)min(100, round($score));
        return ['score' => $s, 'band' => exposure_band($s), 'coverage_pct' => $coverage, 'confidence' => $confidence, 'findings' => $findings,
                'unknown' => $unknown, 'accepted' => $acceptedOut, 'clear' => $clear, 'assessed_at' => date('Y-m-d H:i:s'), 'services' => $cfg['services'] ?? []];
    }

    function exposure_store(int $firewallId): array
    {
        $a = exposure_assess($firewallId);
        db()->prepare('INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings) VALUES (?,?,?,?,?,?)')
            ->execute([$firewallId, $a['score'], $a['band'], $a['coverage_pct'], $a['confidence'],
                       json_encode(['findings' => $a['findings'], 'unknown' => $a['unknown'], 'accepted' => $a['accepted'], 'services' => $a['services'] ?? []], JSON_UNESCAPED_SLASHES)]);
        return $a;
    }

    /** Latest stored assessment per firewall in scope, with the score 7 days earlier for the trend. */
    function exposure_fleet(?int $customerId = null): array
    {
        [$w, $p] = scope_sql('f.customer_id');
        $sql = "SELECT f.id, f.hostname, f.customer_id, c.name AS customer_name, a.score, a.band, a.confidence, a.coverage_pct, a.computed_at, a.findings,
                       (SELECT score FROM exposure_assessments o WHERE o.firewall_id = f.id AND o.computed_at <= DATE_SUB(a.computed_at, INTERVAL 7 DAY)
                         ORDER BY o.computed_at DESC LIMIT 1) AS score_7d
                  FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id
                  LEFT JOIN exposure_assessments a ON a.id = (SELECT MAX(id) FROM exposure_assessments x WHERE x.firewall_id = f.id)
                 WHERE {$w}" . ($customerId ? ' AND f.customer_id = ?' : '') . ' ORDER BY a.score IS NULL, a.score DESC, f.hostname';
        $q = db()->prepare($sql);
        $q->execute($customerId ? array_merge($p, [$customerId]) : $p);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    function exposure_history(int $firewallId, int $limit = 60): array
    {
        $q = db()->prepare('SELECT score, band, confidence, coverage_pct, computed_at FROM exposure_assessments WHERE firewall_id = ? ORDER BY id DESC LIMIT ' . max(1, min(500, $limit)));
        $q->execute([$firewallId]);
        return array_reverse($q->fetchAll(PDO::FETCH_ASSOC));
    }

    function exposure_accept(int $firewallId, string $key, string $reason, string $owner, ?string $expires): array
    {
        if (!isset(exposure_checks()[$key])) { return ['ok' => false, 'error' => 'Unknown finding']; }
        if (mb_strlen(trim($reason)) < 5 || trim($owner) === '') { return ['ok' => false, 'error' => 'An accepted risk needs a reason and an owner']; }
        $exp = null;
        if ($expires !== null && trim($expires) !== '') {
            $ts = strtotime($expires);
            if ($ts === false || $ts <= time()) { return ['ok' => false, 'error' => 'The expiry must be in the future']; }
            $exp = date('Y-m-d H:i:s', $ts);
        }
        $actor = function_exists('policy_actor') ? policy_actor() : 'system';
        db()->prepare('INSERT INTO exposure_accepted_risks (firewall_id, finding_key, reason, owner, expires_at, created_by) VALUES (?,?,?,?,?,?)')
            ->execute([$firewallId, $key, mb_substr(trim($reason), 0, 500), mb_substr(trim($owner), 0, 128), $exp, $actor]);
        audit_log('security.exposure.accept', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => "Risk accepted on firewall #{$firewallId}: {$key}" . ($exp ? " until {$exp}" : ''), 'metadata' => ['reason' => $reason, 'owner' => $owner]]);
        return ['ok' => true, 'error' => ''];
    }

    function exposure_accept_revoke(int $id): array
    {
        $actor = function_exists('policy_actor') ? policy_actor() : 'system';
        $q = db()->prepare('UPDATE exposure_accepted_risks SET revoked_at = NOW(), revoked_by = ? WHERE id = ? AND revoked_at IS NULL');
        $q->execute([$actor, $id]);
        if ($q->rowCount()) {
            audit_log('security.exposure.accept_revoke', ['object_type' => 'exposure_accepted_risk', 'object_id' => (string)$id, 'message' => "Accepted risk #{$id} revoked"]);
        }
        return ['ok' => (bool)$q->rowCount(), 'error' => $q->rowCount() ? '' : 'Not found'];
    }

    /** Save weight overrides (administrators). */
    function exposure_set_weights(array $in, int $unknownShare): array
    {
        $over = [];
        foreach (exposure_checks() as $k => $c) {
            if (isset($in[$k]) && $in[$k] !== '' && is_numeric($in[$k]) && (int)$in[$k] !== $c['weight']) {
                $over[$k] = max(0, min(100, (int)$in[$k]));
            }
        }
        db()->prepare("INSERT INTO settings (name, value) VALUES ('exposure_weights', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([json_encode($over)]);
        db()->prepare("INSERT INTO settings (name, value) VALUES ('exposure_unknown_share', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")
            ->execute([(string)max(0, min(100, $unknownShare))]);
        audit_log('security.exposure.weights', ['object_type' => 'setting', 'object_id' => 'exposure_weights',
            'message' => 'Exposure scoring weights changed', 'metadata' => ['overrides' => $over, 'unknown_share' => $unknownShare]]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('exposure_auto_enabled')) {
    /**
     * Automatic assessment (3.144.0): off unless an administrator turns it on. Assess now always works. When on, the
     * scheduled job (cron/exposure_assess.php, every 6 hours) assesses every firewall.
     */
    function exposure_auto_enabled(): bool
    {
        try {
            $q = db()->prepare("SELECT `value` FROM settings WHERE `name` = 'exposure_auto_assess'");
            $q->execute();
            return (string)$q->fetchColumn() === '1';
        } catch (Throwable $e) {
            return false;
        }
    }

    /** Turn automatic assessment on or off (audited). Callers check security.manage. */
    function exposure_set_auto(bool $on): void
    {
        db()->prepare("INSERT INTO settings (`name`, `value`) VALUES ('exposure_auto_assess', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")
            ->execute([$on ? '1' : '0']);
        if (function_exists('audit_log')) {
            audit_log('security.exposure.auto', ['message' => 'Automatic exposure assessment turned ' . ($on ? 'on' : 'off')]);
        }
    }
}

