<?php
/**
 * OPNMGR normalised configuration snapshot, schema "opnmgr-snapshot/1" (roadmap: providers.snapshot).
 *
 * One vendor-neutral, versioned description of a firewall's configuration as of one stored backup, built from the
 * existing normalised model (inc/platform/config_model.php) plus a few sections that model does not read (VLANs,
 * interface groups, schedules, DHCP ranges, service switches). Every object keeps its native id (MVC uuid, pfSense
 * tracker, interface key, alias name) so it can be traced back to the original.
 *
 * What a snapshot is not:
 *
 *   - Not live state. Its time is the backup's time, and it says so (provenance.source_timestamp_meaning).
 *   - Not a configuration. Nothing ever renders a config.xml from a snapshot; changes go through the policy pipeline,
 *     which edits the raw original.
 *   - Not a copy of the raw file. The original stays in backup storage (inc/backup_storage.php); the snapshot carries
 *     the backup id and the SHA-256 of the bytes it was built from, nothing more.
 *   - Not a secrets store. Only allow-listed fields are copied (the config model's rule); keys, hashes and passwords
 *     never enter it.
 *
 * Rule order: each rule keeps its section (OPNsense MVC "mvc" or legacy <filter> "legacy"), its scope (floating or
 * interface) and its position within that section, exactly as the config model ordered it. Where the relative order
 * of two sections is a property of the platform's ruleset compiler rather than of the file, the snapshot does not
 * invent one; rules.ordering says so.
 *
 * Provenance kinds: "vendor_config_export" (a config.xml uploaded by the agent - every backup today) and
 * "partial_api_snapshot" (reserved for a provider that reads part of a configuration over an API; none exists).
 * "verified_restorable_backup" is never claimed: the backups table records parse validation, not that a restore of
 * that backup was verified.
 *
 * @since opnmgr-snapshot/1
 */

require_once __DIR__ . '/contract.php';
require_once __DIR__ . '/../platform/config_model.php';

if (!defined('PROVIDER_SNAPSHOT_SCHEMA')) {
    define('PROVIDER_SNAPSHOT_SCHEMA', 'opnmgr-snapshot/1');
    /** Bump when the mapping from config model to snapshot changes, so stored or compared snapshots can tell. */
    define('PROVIDER_SNAPSHOT_PARSER_VERSION', 'config_model+snapshot/1.1');
}

if (!function_exists('provider_snapshot_build')) {
    /**
     * Build a snapshot from configuration XML and the context it came from.
     *
     * @param array{firewall_id?:int, hostname?:string, customer_id?:?int, site_id?:?int, backup_id?:?int,
     *              backup_at?:?string, platform_family?:?string, platform_edition?:?string, platform_os_version?:?string,
     *              source_kind?:string} $ctx
     * @return array<string, mixed> ok=false with error when the XML cannot be read
     */
    function provider_snapshot_build(string $xml, array $ctx = []): array
    {
        $model = platform_normalize_config($xml, null);
        if (empty($model['ok'])) {
            return ['schema' => PROVIDER_SNAPSHOT_SCHEMA, 'ok' => false, 'error' => (string)($model['error'] ?? 'Unreadable configuration')];
        }
        $root = platform_parse_xml($xml);
        if ($root === null) {
            return ['schema' => PROVIDER_SNAPSHOT_SCHEMA, 'ok' => false, 'error' => 'Configuration is not well-formed XML'];
        }
        $family = (string)$model['platform'];
        $kind = in_array($ctx['source_kind'] ?? '', ['vendor_config_export', 'partial_api_snapshot'], true)
            ? (string)$ctx['source_kind'] : 'vendor_config_export';
        $fwId = isset($ctx['firewall_id']) ? (int)$ctx['firewall_id'] : null;

        $rules = provider_snapshot_rules($model);
        $ifaces = provider_snapshot_interfaces($model);
        $groups = provider_snapshot_ifgroups($root);
        $zones = provider_snapshot_zones($ifaces, $groups);
        $addresses = provider_snapshot_addresses($model);
        $vpns = provider_snapshot_vpns($model);

        $ha = $model['ha'];
        $unsupported = provider_snapshot_unsupported($root, $family);
        $warnings = [];
        if ($model['nat']['outbound']['mode'] === null && $model['nat']['outbound']['rules']) {
            $warnings[] = 'Outbound NAT rules without a mode';
        }

        return [
            'schema' => PROVIDER_SNAPSHOT_SCHEMA,
            'ok' => true,
            'snapshot_id' => hash('sha256', implode('|', [(string)$fwId, (string)($ctx['backup_id'] ?? ''), (string)$model['fingerprint']])),
            'device' => [
                'firewall_id' => $fwId,
                'hostname' => $ctx['hostname'] ?? null,
                'config_hostname' => $model['system']['hostname'],
                'family' => $family,
                'recorded_family' => $ctx['platform_family'] ?? null,
                'edition' => $family === 'pfsense' ? ($ctx['platform_edition'] ?? null) : null,
                'os_version' => $ctx['platform_os_version'] ?? null,
                'config_version' => $model['config_version'],
            ],
            'tenant' => ['customer_id' => isset($ctx['customer_id']) ? (int)$ctx['customer_id'] : null],
            'site' => ['site_id' => isset($ctx['site_id']) ? (int)$ctx['site_id'] : null],
            'controller' => null,
            'routing_context' => [
                'native_id' => 'default',
                'kind' => 'single_routing_table',
                'gateways' => array_map(fn($g) => ['native_id' => $g['name'], 'interface' => $g['interface'], 'gateway' => $g['gateway'],
                                                   'ip_version' => $g['ipprotocol'], 'default' => $g['default']], $model['gateways']),
            ],
            'zones' => $zones,
            'interfaces' => $ifaces,
            'vlans' => provider_snapshot_vlans($root),
            'addresses' => $addresses,
            'groups' => $groups,
            'services' => provider_snapshot_services($root, $family, $model),
            'schedules' => provider_snapshot_schedules($root),
            'rules' => [
                'ordering' => $family === 'pfsense'
                    ? 'pfSense: one <filter> list in document order; floating rules are evaluated before interface rules.'
                    : 'OPNsense: MVC rules ordered by sequence and legacy <filter> rules in document order, kept as separate sections; the order between sections is the ruleset compiler\'s and is not restated here.',
                'items' => $rules,
            ],
            'nat' => [
                'outbound_mode' => $model['nat']['outbound']['mode'],
                'port_forwards' => $model['nat']['port_forwards'],
                'outbound' => $model['nat']['outbound']['rules'],
                'one_to_one' => $model['nat']['one_to_one'],
            ],
            'routes' => array_map(fn($r) => ['network' => $r['network'], 'gateway' => $r['gateway'], 'enabled' => $r['enabled'],
                                             'description' => $r['description']], $model['routes']),
            'vpns' => $vpns,
            'dhcp' => provider_snapshot_dhcp($root),
            'ha' => [
                'configured' => (bool)$ha['configured'],
                'sync_peer' => $ha['sync_peer'],
                'sync_items' => $ha['sync_items'],
                'pfsync_interface' => $ha['pfsync_interface'],
                'carp_vips' => $ha['carp_vips'],
            ],
            'provenance' => [
                'source_kind' => $kind,
                'source' => isset($ctx['backup_id']) ? 'backups row #' . (int)$ctx['backup_id'] : 'configuration supplied to the builder',
                'backup_id' => isset($ctx['backup_id']) ? (int)$ctx['backup_id'] : null,
                'source_timestamp' => $ctx['backup_at'] ?? null,
                'source_timestamp_meaning' => 'backup time: when this configuration was exported, not the live state of the firewall',
                'raw_sha256' => $model['fingerprint'],
                'raw_location' => 'kept only in backup storage (inc/backup_storage.php); not copied into the snapshot',
                'parser' => 'inc/platform/config_model.php + inc/providers/snapshot.php',
                'parser_version' => PROVIDER_SNAPSHOT_PARSER_VERSION,
                'restore_verified' => false,
                'regenerable' => false,
            ],
            'unsupported' => $unsupported,
            'warnings' => $warnings,
        ];
    }
}

if (!function_exists('provider_snapshot_rules')) {
    /**
     * Ordered filter rules with their native IDs, section and evaluation position.
     * @param array<string, mixed> $model platform_normalize_config() output
     * @return list<array<string, mixed>>
     */
    function provider_snapshot_rules(array $model): array
    {
        $rules = [];
        foreach ($model['filter_rules'] as $i => $r) {
            $pf = (array)($r['platform_fields'] ?? []);
            $rules[] = [
                'native_id'   => (string)$r['id'],
                'list_index'  => $i,
                'section'     => (string)$r['section'],                   // mvc | legacy
                'scope'       => !empty($r['floating']) ? 'floating' : 'interface',
                'position'    => (int)$r['order'] + 1,                    // within its section, evaluation order
                'sequence'    => $r['section'] === 'mvc' ? (int)($r['sequence'] ?? 0) : null,
                'action'      => strtolower((string)$r['action']),
                'enabled'     => (bool)$r['enabled'],
                'quick'       => (bool)$r['quick'],
                'direction'   => (string)$r['direction'],
                'interfaces'  => array_values($r['interface']),
                'interface_not' => (bool)$r['interface_not'],
                'ip_version'  => (string)$r['ipprotocol'],
                'protocol'    => (string)$r['protocol'],
                'source'      => $r['source'],
                'destination' => $r['destination'],
                'log'         => (bool)$r['log'],
                'gateway'     => $r['gateway'],
                'schedule'    => $r['platform_fields']['sched'] ?? null,
                'description' => $r['description'],
                // snapshot/1.1 (additive): what rule analysis needs to reason soundly (inc/rule_analysis.php).
                'tracker'     => $r['platform_fields']['tracker'] ?? null,
                'state_type'  => $r['platform_fields']['statetype'] ?? null,
                'tag'         => $r['platform_fields']['tag'] ?? null,
                'tagged'      => $r['platform_fields']['tagged'] ?? null,
                'associated_rule_id' => $r['platform_fields']['associated-rule-id'] ?? null,
                'match_extras' => array_values(array_map(fn($k) => substr((string)$k, 6),
                                      array_filter(array_keys($pf), fn($k) => str_starts_with((string)$k, 'match:')))),
                'created_at'  => provider_snapshot_epoch($pf['created_time'] ?? null),
                'updated_at'  => provider_snapshot_epoch($pf['updated_time'] ?? null),
            ];
        }

        return $rules;
    }

    /** A configuration time stamp (Unix seconds, as pfSense writes them) as 'Y-m-d H:i:s' UTC, or null. */
    function provider_snapshot_epoch(?string $t): ?string
    {
        if ($t === null || !preg_match('/^\d{9,11}(\.\d+)?$/', $t)) {
            return null;
        }
        return gmdate('Y-m-d H:i:s', (int)$t);
    }

    /**
     * @param array<string, mixed> $model
     * @return list<array<string, mixed>>
     */
    function provider_snapshot_interfaces(array $model): array
    {
        $ifaces = [];
        foreach ($model['interfaces'] as $key => $if) {
            $ifaces[] = [
                'native_id' => (string)$key, 'device' => $if['device'], 'description' => $if['descr'], 'enabled' => (bool)$if['enabled'],
                'ipv4' => $if['ipv4'], 'ipv4_prefix' => $if['subnet'], 'ipv4_network' => $if['network'],
                'ipv6' => $if['ipv6'], 'ipv6_prefix' => $if['subnet6'], 'ipv6_network' => $if['network6'],
            ];
        }
        return $ifaces;
    }

    /**
     * Zones: floating, the firewall itself, each interface and each interface group.
     * @param list<array<string, mixed>> $ifaces
     * @param list<array<string, mixed>> $groups
     * @return list<array<string, mixed>>
     */
    function provider_snapshot_zones(array $ifaces, array $groups): array
    {
        $zones = [['native_id' => '(floating)', 'kind' => 'floating', 'members' => []],
                  ['native_id' => '(self)', 'kind' => 'firewall', 'members' => []]];
        foreach ($ifaces as $if) {
            $zones[] = ['native_id' => $if['native_id'], 'kind' => 'interface', 'members' => [$if['native_id']]];
        }
        foreach ($groups as $g) {
            $zones[] = ['native_id' => $g['native_id'], 'kind' => 'interface_group', 'members' => $g['members']];
        }

        return $zones;
    }

    /**
     * @param array<string, mixed> $model
     * @return list<array<string, mixed>>
     */
    function provider_snapshot_addresses(array $model): array
    {
        $addresses = [];
        foreach ($model['aliases'] as $a) {
            $addresses[] = [
                'native_id' => (string)(($a['id'] ?? '') !== '' && $a['id'] !== null ? $a['id'] : $a['name']),
                'name' => $a['name'], 'type' => $a['type'], 'entries' => array_values($a['content']),
                'enabled' => (bool)$a['enabled'], 'section' => $a['source'], 'description' => $a['description'],
            ];
        }

        return $addresses;
    }

    /**
     * VPN summary only; tunnels, peers and selectors stay in the configuration model.
     * @param array<string, mixed> $model
     * @return array<string, mixed>
     */
    function provider_snapshot_vpns(array $model): array
    {
        $wg = $model['vpn']['wireguard'];
        $ipsec = $model['vpn']['ipsec'];
        $ovpn = $model['vpn']['openvpn'];
        return [
            'wireguard' => ['instances' => array_map(fn($x) => ['native_id' => $x['id'], 'name' => $x['name'], 'enabled' => $x['enabled']], $wg['instances']),
                            'peer_count' => count($wg['peers'])],
            'ipsec'     => ['phase1' => array_map(fn($x) => ['native_id' => $x['ikeid'], 'description' => $x['description'], 'enabled' => $x['enabled'],
                                                             'mobile' => $x['mobile']], $ipsec['phase1']),
                            'phase2_count' => count($ipsec['phase2']), 'swanctl_connection_count' => count($ipsec['connections'])],
            'openvpn'   => ['servers' => array_map(fn($x) => ['native_id' => $x['id'], 'description' => $x['description'], 'enabled' => $x['enabled']], $ovpn['servers']),
                            'clients' => array_map(fn($x) => ['native_id' => $x['id'], 'description' => $x['description'], 'enabled' => $x['enabled']], $ovpn['clients'])],
            'detail'    => 'Summary only: tunnels, peers and selectors are in the configuration model (inc/platform/config_model.php).',
        ];
    }
}

if (!function_exists('provider_snapshot_vlans')) {
    /** @return list<array{native_id:string, parent:?string, tag:?string, description:?string}> */
    function provider_snapshot_vlans(SimpleXMLElement $root): array
    {
        $out = [];
        if (isset($root->vlans)) {
            foreach ($root->vlans->vlan as $v) {
                $if = platform_xml_text($v, 'if');
                $tag = platform_xml_text($v, 'tag');
                if ($if === null && $tag === null) {
                    continue;   // OPNsense keeps an empty <vlan/> placeholder
                }
                $out[] = ['native_id' => (string)(platform_xml_text($v, 'vlanif') ?? (string)($v['uuid'] ?? '')),
                          'parent' => $if, 'tag' => $tag, 'description' => platform_xml_text($v, 'descr')];
            }
        }
        return $out;
    }
}

if (!function_exists('provider_snapshot_ifgroups')) {
    /** @return list<array{native_id:string, members:string[], description:?string}> */
    function provider_snapshot_ifgroups(SimpleXMLElement $root): array
    {
        $out = [];
        if (isset($root->ifgroups)) {
            foreach ($root->ifgroups->ifgroupentry as $g) {
                $name = platform_xml_text($g, 'ifname');
                if ($name === null) {
                    continue;
                }
                $out[] = ['native_id' => $name, 'members' => platform_split_list(platform_xml_text($g, 'members')),
                          'description' => platform_xml_text($g, 'descr')];
            }
        }
        return $out;
    }
}

if (!function_exists('provider_snapshot_schedules')) {
    /** @return list<array{native_id:string, description:?string, time_ranges:int}> */
    function provider_snapshot_schedules(SimpleXMLElement $root): array
    {
        $out = [];
        if (isset($root->schedules)) {
            foreach ($root->schedules->schedule as $s) {
                $name = platform_xml_text($s, 'name');
                if ($name === null) {
                    continue;
                }
                $out[] = ['native_id' => $name, 'description' => platform_xml_text($s, 'descr'), 'time_ranges' => count($s->timerange)];
            }
        }
        return $out;
    }
}

if (!function_exists('provider_snapshot_dhcp')) {
    /**
     * Legacy ISC DHCP servers (<dhcpd><iface>): per interface, enabled and range. Static mappings are counted, not
     * copied (they carry client MACs and names). Kea (OPNsense MVC) is listed under unsupported.
     *
     * @return list<array{interface:string, enabled:bool, range_from:?string, range_to:?string, static_mappings:int}>
     */
    function provider_snapshot_dhcp(SimpleXMLElement $root): array
    {
        $out = [];
        if (isset($root->dhcpd)) {
            foreach ($root->dhcpd->children() as $iface) {
                $range = $iface->range ?? null;
                $out[] = [
                    'interface' => $iface->getName(),
                    'enabled' => isset($iface->enable) && trim((string)$iface->enable) !== '0',
                    'range_from' => $range !== null ? platform_xml_text($range, 'from') : null,
                    'range_to' => $range !== null ? platform_xml_text($range, 'to') : null,
                    'static_mappings' => count($iface->staticmap),
                ];
            }
        }
        return $out;
    }
}

if (!function_exists('provider_snapshot_services')) {
    /**
     * Service switches the configuration states outright. Each names the element it was read from.
     *
     * @return list<array{name:string, enabled:bool, detail:?string, source:string}>
     */
    function provider_snapshot_services(SimpleXMLElement $root, string $family, array $model): array
    {
        $sys = $model['system'];
        $out = [
            ['name' => 'ssh', 'enabled' => (bool)$sys['ssh_enabled'], 'detail' => null, 'source' => 'system/ssh'],
        ];
        if (!empty($sys['webgui'])) {
            $out[] = ['name' => 'webgui', 'enabled' => true,
                      'detail' => trim(($sys['webgui']['protocol'] ?? '') . ' ' . ($sys['webgui']['port'] ?? '')), 'source' => 'system/webgui'];
        }
        if (isset($root->unbound)) {
            $out[] = ['name' => 'dns_resolver', 'enabled' => isset($root->unbound->enable), 'detail' => 'unbound', 'source' => 'unbound'];
        }
        $plus = $root->xpath('/opnsense/OPNsense/unboundplus/general/enabled') ?: [];
        if ($plus) {
            $out[] = ['name' => 'dns_resolver', 'enabled' => trim((string)$plus[0]) === '1', 'detail' => 'unbound',
                      'source' => 'OPNsense/unboundplus/general/enabled'];
        }
        if (isset($root->dnsmasq) && $root->dnsmasq->count() > 0) {
            $en = isset($root->dnsmasq->enable) && trim((string)$root->dnsmasq->enable) !== '0';
            $out[] = ['name' => 'dns_forwarder', 'enabled' => $en, 'detail' => 'dnsmasq', 'source' => 'dnsmasq'];
        }
        if ($sys['ntp_servers']) {
            $out[] = ['name' => 'ntp_client', 'enabled' => true, 'detail' => implode(' ', $sys['ntp_servers']), 'source' => 'system/timeservers'];
        }
        if ($model['logging']['remote_servers']) {
            $out[] = ['name' => 'remote_syslog', 'enabled' => true, 'detail' => implode(' ', $model['logging']['remote_servers']),
                      'source' => $family === 'pfsense' ? 'syslog' : 'OPNsense/Syslog/destinations'];
        }
        return $out;
    }
}

if (!function_exists('provider_snapshot_unsupported')) {
    /**
     * Sections present in the configuration that the snapshot does not model, by element path. Listed so a consumer
     * never mistakes "absent from the snapshot" for "absent from the firewall".
     *
     * @return list<string>
     */
    function provider_snapshot_unsupported(SimpleXMLElement $root, string $family): array
    {
        $modelled = ['version', 'lastchange', 'revision', 'system', 'interfaces', 'aliases', 'filter', 'nat', 'staticroutes',
                     'gateways', 'virtualip', 'hasync', 'vlans', 'ifgroups', 'schedules', 'dhcpd', 'unbound', 'dnsmasq',
                     'syslog', 'wireguard', 'ipsec', 'openvpn', 'OPNsense'];
        $out = [];
        foreach ($root->children() as $c) {
            $n = $c->getName();
            if (!in_array($n, $modelled, true) && $c->count() > 0) {
                $out[] = $n;
            }
        }
        if ($family === 'opnsense') {
            $mvcModelled = ['Firewall', 'Gateways', 'wireguard', 'Swanctl', 'IPsec', 'OpenVPN', 'unboundplus', 'Syslog'];
            foreach ($root->xpath('/opnsense/OPNsense/*') ?: [] as $c) {
                $n = $c->getName();
                if (!in_array($n, $mvcModelled, true) && $c->count() > 0) {
                    $out[] = 'OPNsense/' . $n;
                }
            }
            $filterKnown = ['rules', 'snatrules', 'onetoone', 'general'];
            foreach ($root->xpath('/opnsense/OPNsense/Firewall/Filter/*') ?: [] as $c) {
                if (!in_array($c->getName(), $filterKnown, true) && $c->count() > 0) {
                    $out[] = 'OPNsense/Firewall/Filter/' . $c->getName();
                }
            }
        }
        sort($out);
        return array_values(array_unique($out));
    }
}

if (!function_exists('provider_snapshot_for_firewall')) {
    /**
     * The snapshot of a firewall's newest readable backup, for a user. A firewall outside the user's customer scope
     * answers exactly like a missing one (status 404), so ids cannot be probed.
     *
     * @return array{status:int, error:string, snapshot:?array}
     */
    function provider_snapshot_for_firewall(int $firewallId, ?int $userId = null): array
    {
        require_once __DIR__ . '/../scope.php';
        require_once __DIR__ . '/../config_drift.php';
        require_once __DIR__ . '/../backup_storage.php';
        $s = db()->prepare('SELECT id, hostname, customer_id, site_id, platform_family, platform_edition, platform_os_version FROM firewalls WHERE id = ?');
        $s->execute([$firewallId]);
        $fw = $s->fetch(PDO::FETCH_ASSOC);
        if (!$fw || !scope_can_firewall($firewallId, $userId)) {
            return ['status' => 404, 'error' => 'Firewall not found', 'snapshot' => null];
        }
        $diag = null;
        $row = drift_latest_backup($firewallId, 500, $diag);
        if ($row === null) {
            return ['status' => 200, 'error' => 'No configuration backup with a readable file exists for this firewall yet.', 'snapshot' => null];
        }
        $loaded = drift_load_backup_xml((int)$row['id']);
        if (!$loaded['ok']) {
            return ['status' => 200, 'error' => (string)$loaded['error'], 'snapshot' => null];
        }
        $snap = provider_snapshot_build($loaded['xml'], [
            'firewall_id' => (int)$fw['id'], 'hostname' => (string)$fw['hostname'],
            'customer_id' => $fw['customer_id'] !== null ? (int)$fw['customer_id'] : null,
            'site_id' => $fw['site_id'] !== null ? (int)$fw['site_id'] : null,
            'backup_id' => (int)$row['id'], 'backup_at' => (string)($row['uploaded_at'] ?: $row['created_at']),
            'platform_family' => $fw['platform_family'], 'platform_edition' => $fw['platform_edition'],
            'platform_os_version' => $fw['platform_os_version'],
        ]);
        return ['status' => 200, 'error' => $snap['ok'] ? '' : (string)$snap['error'], 'snapshot' => $snap];
    }
}
