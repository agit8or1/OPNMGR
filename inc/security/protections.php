<?php
/**
 * Security Center protection catalog (3.97.0): the controls a security profile switches on, and how each compiles into
 * policy components. Every protection documents its risk, what it does, its expected impact, what it depends on and
 * where it works, so the comparison table, the profile editor and the deployment wizard all say the same thing.
 *
 * Modes: off | monitor | enforce. "monitor" is offered only where it means something real (the reputation list is
 * kept current on the firewall and matches are visible, but nothing is blocked).
 *
 * Customer-specific values are policy variables, set per customer or firewall on the profile page:
 *   wan_interface, lan_interface      default wan / lan (set globally for the profile's template at publish)
 *   management_sources                 who may reach the firewall's GUI and SSH from the internet (required by that protection)
 *   authorized_smtp_servers            mail servers LAN clients may reach on port 25 (required by that protection)
 */

if (!function_exists('security_protection_catalog')) {
    defined('SECURITY_PRIVATE_NETS') || define('SECURITY_PRIVATE_NETS', ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']);

    function security_protection_catalog(): array
    {
        return [
            'reputation' => [
                'label' => 'IP reputation blocking', 'category' => 'Threat intelligence', 'risk' => 'high', 'modes' => ['off', 'monitor', 'enforce'],
                'options' => ['direction' => ['inbound', 'both']],
                'explanation' => 'Blocks traffic from (and, with both directions, to) addresses on the enabled threat-intelligence feeds, through one list the firewall refreshes from OPNManager.',
                'impact' => 'Very low for inbound blocking. Outbound blocking can stop a legitimate site that shares an address with a listed one; the list is explained per address in IP lookup.',
                'depends' => 'At least one enabled threat-intelligence feed (reputation, C2, abuse or malware; not Tor or geolocation) whose terms allow delivery to firewalls.',
                'compat' => 'OPNsense and pfSense',
            ],
            'inbound_legacy' => [
                'label' => 'Block RDP, SMB and Telnet from the internet', 'category' => 'Exposure', 'risk' => 'high', 'modes' => ['off', 'enforce'],
                'explanation' => 'Blocks inbound TCP/UDP 3389 (RDP), 445 and 139 (SMB), 135 (RPC) and 23 (Telnet) on the internet-facing interface, ahead of other rules.',
                'impact' => 'Stops any port forward that publishes these services on purpose. Use a VPN instead, or add an override for that firewall.',
                'depends' => 'wan_interface (default wan).',
                'compat' => 'OPNsense and pfSense',
            ],
            'management_access' => [
                'label' => 'Restrict firewall management from the internet', 'category' => 'Management', 'risk' => 'high', 'modes' => ['off', 'enforce'],
                'explanation' => 'Allows the firewall\'s GUI and SSH (TCP 22, 80, 443) from the internet only from the listed sources, and blocks everyone else.',
                'impact' => 'Anyone managing the firewall from an unlisted address is locked out. The plan is refused if the manager\'s own addresses are not among the sources.',
                'depends' => 'management_sources (required, per customer or firewall); wan_interface.',
                'compat' => 'OPNsense and pfSense',
            ],
            'outbound_smb' => [
                'label' => 'Block SMB to the internet', 'category' => 'Outbound', 'risk' => 'medium', 'modes' => ['off', 'enforce'],
                'explanation' => 'Stops LAN clients reaching TCP 445 and 139 outside private address space, which ransomware and credential theft use. SMB between internal networks is unaffected.',
                'impact' => 'Breaks only SMB to internet hosts, for example a file share mounted over the internet without a VPN.',
                'depends' => 'lan_interface (default lan).',
                'compat' => 'OPNsense and pfSense',
            ],
            'outbound_smtp' => [
                'label' => 'Allow outbound mail (port 25) only to authorized servers', 'category' => 'Outbound', 'risk' => 'medium', 'modes' => ['off', 'enforce'],
                'explanation' => 'LAN clients may reach TCP 25 only on the listed mail servers and inside private address space; spam bots on infected clients cannot send mail directly.',
                'impact' => 'Breaks devices that send mail directly to other servers on port 25 (scanners, appliances) unless their server is listed. Submission (587, 465) is unaffected.',
                'depends' => 'authorized_smtp_servers (required); lan_interface.',
                'compat' => 'OPNsense and pfSense',
            ],
            'emergency_ready' => [
                'label' => 'Emergency blocking ready', 'category' => 'Incident response', 'risk' => 'high', 'modes' => ['off', 'enforce'],
                'explanation' => 'Adds the empty table OPNMGR_EMERGENCY and the rules that block it in both directions, so an emergency block (Security Center > Emergency blocking) takes effect within a check-in instead of a configuration change.',
                'impact' => 'None until an address is added to the table. Entries expire on the firewall itself.',
                'depends' => 'wan_interface and lan_interface. OPNsense only (an "External (advanced)" alias).',
                'compat' => 'OPNsense',
            ],
            'force_dns' => [
                'label' => 'Force DNS through the firewall', 'category' => 'DNS', 'risk' => 'medium', 'modes' => ['off', 'enforce'],
                'explanation' => 'LAN clients may use DNS (TCP/UDP 53) only on the firewall itself, so its resolver and any DNS filtering apply to everyone.',
                'impact' => 'Breaks clients configured with outside DNS servers on port 53. Encrypted DNS (DoH/DoT) is not affected by this rule.',
                'depends' => 'lan_interface; the firewall\'s resolver must be serving the LAN.',
                'compat' => 'OPNsense and pfSense',
            ],
            // 3.106.0
            'upnp_off' => [
                'label' => 'Turn off UPnP', 'category' => 'Exposure', 'risk' => 'medium', 'modes' => ['off', 'enforce'],
                'explanation' => 'UPnP lets any device on the network open ports to the internet without anyone approving it; malware uses it to expose itself.',
                'impact' => 'Games consoles and some conferencing tools that relied on UPnP need a port forward instead. Removing the protection does not switch UPnP back on.',
                'depends' => 'Nothing (no change when the UPnP plugin is not installed or already off).',
                'compat' => 'OPNsense only',
            ],
            'remote_logging' => [
                'label' => 'Send logs to a remote server', 'category' => 'Logging', 'risk' => 'low', 'modes' => ['off', 'enforce'],
                'explanation' => 'Copies the firewall\'s logs to a log server or SIEM, so they survive a compromise or a failed disk and can be searched centrally.',
                'impact' => 'None on traffic. Needs a reachable syslog server (UDP 514 by default).',
                'depends' => 'syslog_host (required, per customer or firewall).',
                'compat' => 'OPNsense and pfSense',
            ],
            'dns_filtering' => [
                'label' => 'DNS filtering of malicious domains', 'category' => 'DNS', 'risk' => 'high', 'modes' => ['off', 'enforce'],
                'options' => ['size' => ['medium', 'mini', 'full']],
                'explanation' => 'The firewall\'s DNS resolver refuses to look up malware, phishing, command-and-control and scam domains (Hagezi Threat Intelligence Feeds, downloaded by the firewall from the publisher).',
                'impact' => 'Low: a wrongly listed site stops resolving until it is allowed on the DNS filtering page. The full list needs more memory on the firewall.',
                'depends' => 'Unbound DNS enabled on the firewall; clients using the firewall for DNS (pair with "Force DNS through the firewall"). OPNsense 25.7 or later.',
                'compat' => 'OPNsense only (pfSense: pfBlockerNG, not managed)',
            ],
        ];
    }

    /** The shipped profiles: mode per protection, and which protections are mandatory. */
    function security_builtin_profiles(): array
    {
        $p = fn(string $mode, bool $mandatory = false, array $options = []) => ['mode' => $mode, 'mandatory' => $mandatory, 'options' => $options];
        return [
            'monitor' => ['name' => 'Monitor only', 'description' => 'Changes nothing that blocks traffic: keeps the reputation list on the firewall so matches can be seen.',
                'settings' => ['reputation' => $p('monitor', false, ['direction' => 'both']), 'inbound_legacy' => $p('off'), 'management_access' => $p('off'),
                               'outbound_smb' => $p('off'), 'outbound_smtp' => $p('off'), 'force_dns' => $p('off'), 'emergency_ready' => $p('off'), 'dns_filtering' => $p('off'),
                               'upnp_off' => $p('off'), 'remote_logging' => $p('off')]],
            'standard' => ['name' => 'Standard', 'description' => 'Low-impact essentials: reputation blocking inbound and no RDP, SMB or Telnet from the internet.',
                'settings' => ['reputation' => $p('enforce', true, ['direction' => 'inbound']), 'inbound_legacy' => $p('enforce'), 'management_access' => $p('off'),
                               'outbound_smb' => $p('off'), 'outbound_smtp' => $p('off'), 'force_dns' => $p('off'), 'emergency_ready' => $p('enforce', true), 'dns_filtering' => $p('off'),
                               'upnp_off' => $p('off'), 'remote_logging' => $p('off')]],
            'enhanced' => ['name' => 'Enhanced', 'description' => 'Recommended for typical MSP-managed businesses: Standard, plus outbound reputation blocking, DNS filtering of malicious domains, UPnP off, restricted management and no SMB to the internet.',
                'settings' => ['reputation' => $p('enforce', true, ['direction' => 'both']), 'inbound_legacy' => $p('enforce', true), 'management_access' => $p('enforce'),
                               'outbound_smb' => $p('enforce'), 'outbound_smtp' => $p('off'), 'force_dns' => $p('off'), 'emergency_ready' => $p('enforce', true),
                               'dns_filtering' => $p('enforce', false, ['size' => 'medium']), 'upnp_off' => $p('enforce'), 'remote_logging' => $p('off')]],
            'strict' => ['name' => 'Strict', 'description' => 'Enhanced, plus outbound mail only to authorized servers and DNS only through the firewall. Validate each customer first.',
                'settings' => ['reputation' => $p('enforce', true, ['direction' => 'both']), 'inbound_legacy' => $p('enforce', true), 'management_access' => $p('enforce', true),
                               'outbound_smb' => $p('enforce', true), 'outbound_smtp' => $p('enforce'), 'force_dns' => $p('enforce'), 'emergency_ready' => $p('enforce', true),
                               'dns_filtering' => $p('enforce', false, ['size' => 'medium']), 'upnp_off' => $p('enforce', true), 'remote_logging' => $p('off')]],
        ];
    }

    /** Normalise settings from a form or an import: every catalog protection, valid modes and options only. */
    function security_profile_normalize(array $in): array
    {
        $out = [];
        foreach (security_protection_catalog() as $key => $c) {
            $s = (array)($in[$key] ?? []);
            $m = (string)($s['mode'] ?? 'off');
            $mode = in_array($m, $c['modes'], true) ? $m : 'off';
            $opts = [];
            foreach ($c['options'] ?? [] as $o => $allowed) {
                $opts[$o] = in_array($s['options'][$o] ?? null, $allowed, true) ? $s['options'][$o] : $allowed[0];
            }
            $out[$key] = ['mode' => $mode, 'mandatory' => $mode !== 'off' && !empty($s['mandatory']), 'options' => $opts];
        }
        return $out;
    }

    /**
     * Compile profile settings into policy template content.
     * @return array{ok:bool, errors:string[], content:array, keys:array<string,string[]>, feeds:string[]}
     *   keys: protection => the component keys it produced (what an override excepts)
     */
    function security_profile_compile(array $settings): array
    {
        $settings = security_profile_normalize($settings);
        $components = [];
        $keys = [];
        $vars = [];
        $errors = [];
        $feeds = [];
        $declare = function (string $name, string $type, string $label) use (&$vars) {
            $vars[$name] = ['name' => $name, 'type' => $type, 'required' => true, 'description' => $label];
        };
        $add = function (string $protection, array $c) use (&$components, &$keys) {
            $components[] = $c;
            $keys[$protection][] = $c['key'];
        };
        $needPrivate = false;
        $lan = ['{{lan_interface}}'];
        $wan = ['{{wan_interface}}'];

        if ($settings['reputation']['mode'] !== 'off') {
            if (!function_exists('security_rep_delivery_allowed')) {
                require_once __DIR__ . '/reputation.php';
            }
            // Threat categories only: anonymity lists (Tor) and geolocation data are not "bad addresses" for a profile.
            foreach (db()->query("SELECT * FROM security_feed_providers WHERE customer_id IS NULL AND category NOT IN ('anonymity', 'geo') ORDER BY slug")
                         ->fetchAll(PDO::FETCH_ASSOC) as $p) {
                if (security_rep_delivery_allowed($p)['ok']) {
                    $feeds[] = $p['slug'];
                }
            }
            if (!$feeds) {
                $errors[] = 'IP reputation blocking needs at least one enabled threat-intelligence feed whose terms allow delivery to firewalls (Security Center > Threat intelligence)';
            } else {
                $both = $settings['reputation']['options']['direction'] === 'both';
                $declare('wan_interface', 'interface', 'Internet-facing interface');
                if ($both) { $declare('lan_interface', 'interface', 'LAN interface'); }
                $add('reputation', ['key' => 'sp_reputation', 'type' => 'ip_reputation', 'name' => 'OPNMGR_SP_REPUTATION', 'feeds' => $feeds,
                    'direction' => $both ? 'both' : 'inbound', 'wan_interfaces' => $wan, 'lan_interfaces' => $both ? $lan : [],
                    'mode' => $settings['reputation']['mode'] === 'monitor' ? 'monitor' : 'block', 'log' => true, 'include_manual' => true,
                    'update_hours' => '6', 'description' => 'Security profile: IP reputation']);
            }
        }
        if ($settings['inbound_legacy']['mode'] === 'enforce') {
            $declare('wan_interface', 'interface', 'Internet-facing interface');
            $add('inbound_legacy', ['key' => 'sp_legacy_ports', 'type' => 'alias', 'name' => 'OPNMGR_SP_LEGACY_PORTS', 'alias_type' => 'port',
                'content' => ['3389', '445', '139', '135', '23'], 'description' => 'Security profile: RDP, SMB, RPC and Telnet ports']);
            $add('inbound_legacy', ['key' => 'sp_legacy_block', 'type' => 'filter_rule', 'action' => 'block', 'interfaces' => $wan, 'direction' => 'in',
                'protocol' => 'tcp/udp', 'source' => 'any', 'destination' => 'any', 'destination_port' => 'OPNMGR_SP_LEGACY_PORTS', 'log' => true,
                'position' => 'top', 'description' => 'Security profile: block RDP, SMB, RPC and Telnet from the internet']);
        }
        if ($settings['management_access']['mode'] === 'enforce') {
            $declare('wan_interface', 'interface', 'Internet-facing interface');
            $declare('management_sources', 'list:network', 'Sources allowed to manage the firewall from the internet');
            $add('management_access', ['key' => 'sp_mgmt', 'type' => 'management_access', 'interface' => '{{wan_interface}}',
                'sources' => '{{management_sources}}', 'ports' => ['22', '80', '443'], 'block_others' => true,
                'alias_name' => 'OPNMGR_SP_MGMT', 'description' => 'Security profile: management access']);
        }
        if ($settings['outbound_smb']['mode'] === 'enforce') {
            $needPrivate = true;
            $declare('lan_interface', 'interface', 'LAN interface');
            $add('outbound_smb', ['key' => 'sp_smb_ports', 'type' => 'alias', 'name' => 'OPNMGR_SP_SMB_PORTS', 'alias_type' => 'port',
                'content' => ['445', '139'], 'description' => 'Security profile: SMB ports']);
            $add('outbound_smb', ['key' => 'sp_smb_internal', 'type' => 'filter_rule', 'action' => 'pass', 'interfaces' => $lan, 'direction' => 'in',
                'protocol' => 'tcp', 'source' => 'any', 'destination' => 'OPNMGR_SP_PRIVATE_NETS', 'destination_port' => 'OPNMGR_SP_SMB_PORTS',
                'position' => 'top', 'description' => 'Security profile: SMB inside private networks']);
            $add('outbound_smb', ['key' => 'sp_smb_block', 'type' => 'filter_rule', 'action' => 'block', 'interfaces' => $lan, 'direction' => 'in',
                'protocol' => 'tcp', 'source' => 'any', 'destination' => 'any', 'destination_port' => 'OPNMGR_SP_SMB_PORTS', 'log' => true,
                'position' => 'top', 'description' => 'Security profile: block SMB to the internet']);
        }
        if ($settings['outbound_smtp']['mode'] === 'enforce') {
            $needPrivate = true;
            $declare('lan_interface', 'interface', 'LAN interface');
            $declare('authorized_smtp_servers', 'list:network', 'Mail servers LAN clients may reach on port 25');
            $add('outbound_smtp', ['key' => 'sp_smtp_servers', 'type' => 'alias', 'name' => 'OPNMGR_SP_SMTP_SERVERS', 'alias_type' => 'network',
                'content' => '{{authorized_smtp_servers}}', 'description' => 'Security profile: authorized mail servers']);
            $add('outbound_smtp', ['key' => 'sp_smtp_allowed', 'type' => 'filter_rule', 'action' => 'pass', 'interfaces' => $lan, 'direction' => 'in',
                'protocol' => 'tcp', 'source' => 'any', 'destination' => 'OPNMGR_SP_SMTP_SERVERS', 'destination_port' => '25',
                'position' => 'top', 'description' => 'Security profile: mail to authorized servers']);
            $add('outbound_smtp', ['key' => 'sp_smtp_internal', 'type' => 'filter_rule', 'action' => 'pass', 'interfaces' => $lan, 'direction' => 'in',
                'protocol' => 'tcp', 'source' => 'any', 'destination' => 'OPNMGR_SP_PRIVATE_NETS', 'destination_port' => '25',
                'position' => 'top', 'description' => 'Security profile: mail inside private networks']);
            $add('outbound_smtp', ['key' => 'sp_smtp_block', 'type' => 'filter_rule', 'action' => 'block', 'interfaces' => $lan, 'direction' => 'in',
                'protocol' => 'tcp', 'source' => 'any', 'destination' => 'any', 'destination_port' => '25', 'log' => true,
                'position' => 'top', 'description' => 'Security profile: block other outbound mail']);
        }
        if ($settings['force_dns']['mode'] === 'enforce') {
            $declare('lan_interface', 'interface', 'LAN interface');
            $add('force_dns', ['key' => 'sp_dns_self', 'type' => 'filter_rule', 'action' => 'pass', 'interfaces' => $lan, 'direction' => 'in',
                'protocol' => 'tcp/udp', 'source' => 'any', 'destination' => 'self', 'destination_port' => '53',
                'position' => 'top', 'description' => 'Security profile: DNS to the firewall']);
            $add('force_dns', ['key' => 'sp_dns_block', 'type' => 'filter_rule', 'action' => 'block', 'interfaces' => $lan, 'direction' => 'in',
                'protocol' => 'tcp/udp', 'source' => 'any', 'destination' => 'any', 'destination_port' => '53', 'log' => true,
                'position' => 'top', 'description' => 'Security profile: block other DNS servers']);
        }
        if ($settings['upnp_off']['mode'] === 'enforce') {
            $add('upnp_off', ['key' => 'sp_upnp_off', 'type' => 'upnp_disable', 'description' => 'Security profile: UPnP off']);
        }
        if ($settings['remote_logging']['mode'] === 'enforce') {
            $declare('syslog_host', 'host', 'Log server the firewall sends its logs to');
            $add('remote_logging', ['key' => 'sp_syslog', 'type' => 'remote_syslog', 'host' => '{{syslog_host}}', 'port' => '514', 'transport' => 'udp4']);
        }
        if ($settings['dns_filtering']['mode'] === 'enforce') {
            $list = ['mini' => 'hgz013', 'medium' => 'hgz012', 'full' => 'hgz011'][$settings['dns_filtering']['options']['size']] ?? 'hgz012';
            $add('dns_filtering', ['key' => 'sp_dns_filtering', 'type' => 'dns_blocklist', 'lists' => [$list], 'feeds' => [], 'block_domains' => [],
                'allow_domains' => [], 'source_nets' => [], 'nxdomain' => false, 'description' => 'Security profile: DNS filtering']);
        }
        if ($settings['emergency_ready']['mode'] === 'enforce') {
            $declare('wan_interface', 'interface', 'Internet-facing interface');
            $declare('lan_interface', 'interface', 'LAN interface');
            $add('emergency_ready', ['key' => 'sp_emergency', 'type' => 'emergency_table', 'wan_interfaces' => $wan, 'lan_interfaces' => $lan, 'log' => true]);
        }
        if ($needPrivate) {
            array_unshift($components, ['key' => 'sp_private_nets', 'type' => 'alias', 'name' => 'OPNMGR_SP_PRIVATE_NETS', 'alias_type' => 'network',
                'content' => SECURITY_PRIVATE_NETS, 'description' => 'Security profile: private address space']);
        }
        if (!$components && !$errors) {
            $errors[] = 'The profile turns every protection off, so there is nothing to deploy';
        }
        return ['ok' => !$errors, 'errors' => $errors, 'content' => ['variables' => array_values($vars), 'components' => $components],
                'keys' => $keys, 'feeds' => $feeds];
    }
}
