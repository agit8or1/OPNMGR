<?php
/**
 * The pfSense agent's telemetry collector (agent/pfsense/opnmgr_collect.php), run end to end against a simulated
 * pfSense: stand-in pfSense PHP includes (config.inc, gwlb.inc, service-utils.inc, ipsec.inc, openvpn.inc,
 * config.lib.inc) on the include_path, and stand-in FreeBSD tools (route, ifconfig, sysctl, df, netstat, pkg,
 * freebsd-version, hostname, uptime) on PATH that print fixed FreeBSD-format output.
 *
 * The collector itself is the real file, unmodified. The stand-ins model the pfSense APIs it calls, so this proves
 * the mapping from pfSense's data to the check-in payload, not behaviour on a real pfSense box (there is none in
 * the lab; see docs/PLATFORMS.md). /usr/local/bin/wg and /etc/version are absolute paths and are not simulated.
 *
 * No database is used; the suite still refuses a non-test DB_NAME like every other suite.
 *
 *   DB_NAME=opnsense_fw_test php tests/pfsense_collector_test.php
 */

require_once __DIR__ . '/bootstrap.php';

$pfcol_dir = sys_get_temp_dir() . '/opnmgr-pfcollect-test-' . getmypid();
@mkdir($pfcol_dir . '/bin', 0700, true);
@mkdir($pfcol_dir . '/inc', 0700, true);
register_shutdown_function(function () use ($pfcol_dir) {
    exec('rm -rf ' . escapeshellarg($pfcol_dir));
});

/** Write an executable stand-in tool that prints $out (by argument string when $out is an array). */
function pfcol_tool(string $dir, string $name, string|array $out): void
{
    $sh = "#!/bin/sh\n";
    if (is_string($out)) {
        $sh .= "cat <<'PFCOL_EOF'\n{$out}\nPFCOL_EOF\n";
    } else {
        $sh .= "case \"\$*\" in\n";
        foreach ($out as $args => $text) {
            $sh .= "  " . ($args === '*' ? '*' : "'" . $args . "'") . ")\ncat <<'PFCOL_EOF'\n{$text}\nPFCOL_EOF\n  ;;\n";
        }
        $sh .= "esac\n";
    }
    file_put_contents("{$dir}/bin/{$name}", $sh);
    chmod("{$dir}/bin/{$name}", 0755);
}

/** Run the collector with the simulated pfSense; returns [decoded payload|null, raw stdout]. */
function pfcol_run(string $dir, array $args = [], array $extraEnv = []): array
{
    $cmd = array_merge([PHP_BINARY, '-d', 'include_path=' . $dir . '/inc', '-f', TEST_ROOT . '/agent/pfsense/opnmgr_collect.php', '--'], $args);
    $env = array_merge(getenv(), ['PATH' => $dir . '/bin:/usr/bin:/bin'], $extraEnv);
    $p = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $dir, $env);
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    stream_get_contents($pipes[2]);
    fclose($pipes[2]);
    proc_close($p);
    return [json_decode((string)$out, true), (string)$out];
}

// --- stand-in FreeBSD tools ------------------------------------------------------------------------------------
pfcol_tool($pfcol_dir, 'route', "   route to: default\ndestination: default\n       mask: default\n    gateway: 198.51.100.1\n  interface: vtnet0\n      flags: <UP,GATEWAY,DONE,STATIC>");
$pfcol_ifconfig_all = <<<'TXT'
vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	inet 198.51.100.10 netmask 0xffffff00 broadcast 198.51.100.255
	inet6 fe80::1%vtnet0 prefixlen 64 scopeid 0x1
	inet6 2001:db8::10 prefixlen 64
vtnet1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
	inet 192.168.50.1 netmask 0xffffff00 broadcast 192.168.50.255
	inet 192.168.50.254 netmask 0xffffffff vhid 3
	carp: MASTER vhid 3 advbase 1 advskew 0
	inet 192.168.50.253 netmask 0xffffffff vhid 4
	carp: BACKUP vhid 4 advbase 2 advskew 100
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
	inet6 ::1 prefixlen 128
TXT;
pfcol_tool($pfcol_dir, 'ifconfig', [
    'vtnet0' => "vtnet0: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tinet 198.51.100.10 netmask 0xffffff00 broadcast 198.51.100.255",
    'vtnet1' => "vtnet1: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tinet 192.168.60.7 netmask 0xffffff00 broadcast 192.168.60.255",
    '*'      => $pfcol_ifconfig_all,
]);
pfcol_tool($pfcol_dir, 'sysctl', [
    '-n vm.loadavg'                   => '{ 0.52 0.40 0.31 }',
    '-n hw.physmem'                   => '4294967296',
    '-n vm.stats.vm.v_active_count'   => '100000',
    '-n vm.stats.vm.v_inactive_count' => '50000',
    '-n vm.stats.vm.v_laundry_count'  => '12144',
    '-n hw.pagesize'                  => '4096',
    '-n kern.cp_time'                 => '1000 0 500 100 8400',
    '-n hw.ncpu'                      => '4',
]);
pfcol_tool($pfcol_dir, 'df', "Filesystem 1024-blocks Used Avail Capacity Mounted on\n/dev/gpt/rootfs 20971520 5242880 15728640 25% /");
pfcol_tool($pfcol_dir, 'netstat', "Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll\nvtnet0 1500 <Link#1>      52:54:00:aa:bb:cc  123456     0     0  987654321    65432     0  123456789     0\nvtnet0    - 198.51.100.0/ 198.51.100.10         10     -     -        800       12     -       1000     -");
pfcol_tool($pfcol_dir, 'pkg', "pfSense-2.7.2\npfSense-base-2.7.2\nwireguard-tools-1.0\nnginx-1.24\nstrongswan-5.9.11\nnexus-agent-1.0\nopenvpn-2.6.8");
pfcol_tool($pfcol_dir, 'freebsd-version', '14.0-CURRENT');
pfcol_tool($pfcol_dir, 'hostname', 'pf-test.example.net');
pfcol_tool($pfcol_dir, 'uptime', ' 9:41AM  up 12 days,  3:04, 1 user, load averages: 0.52, 0.40, 0.31');

// --- stand-in pfSense includes ---------------------------------------------------------------------------------
$pfcol_key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$pfcol_csr = openssl_csr_new(['commonName' => 'pf-test.example.net'], $pfcol_key);
$pfcol_crt = openssl_csr_sign($pfcol_csr, null, $pfcol_key, 30, [], 7);
openssl_x509_export($pfcol_crt, $pfcol_pem);
openssl_pkey_export($pfcol_key, $pfcol_prv);
$pfcol_parsed = openssl_x509_parse($pfcol_pem);

$pfcol_config = [
    'version'    => '23.3',
    'interfaces' => ['lan' => ['ipaddr' => '192.168.50.1', 'subnet' => '24']],
    'hasync'     => ['synchronizetoip' => '192.168.50.2'],
    'system'     => ['webgui' => ['ssl-certref' => 'webcert01']],
    'cert'       => [
        ['refid' => 'webcert01', 'descr' => 'webConfigurator', 'crt' => base64_encode($pfcol_pem), 'prv' => base64_encode($pfcol_prv)],
        ['refid' => 'other02', 'descr' => 'unused', 'crt' => base64_encode($pfcol_pem)],
        ['descr' => 'no refid, skipped'],
    ],
    'ca'         => [['refid' => 'ca01', 'descr' => 'Internal CA', 'crt' => 'not base64 pem']],
];
file_put_contents("{$pfcol_dir}/inc/config.inc", '<?php
$config = ' . var_export($pfcol_config, true) . ';
if (getenv("PFCOL_LAN_DHCP") === "1") { $config["interfaces"]["lan"] = ["if" => "vtnet1", "ipaddr" => "dhcp"]; }
if (getenv("PFCOL_CONFIG_GET_PATH") === "1") {
    function config_get_path(string $path, $default = null) {
        global $config;
        $node = $config;
        foreach (explode("/", $path) as $k) {
            if (!is_array($node) || !array_key_exists($k, $node)) { return $default; }
            $node = $node[$k];
        }
        return $node;
    }
}
');
file_put_contents("{$pfcol_dir}/inc/util.inc", "<?php\n");
file_put_contents("{$pfcol_dir}/inc/interfaces.inc", "<?php\n");
file_put_contents("{$pfcol_dir}/inc/config.lib.inc", "<?php\nfunction config_restore(\$f) { return 0; }\n");
file_put_contents("{$pfcol_dir}/inc/gwlb.inc", <<<'PHP'
<?php
function return_gateways_status($byname = false) {
    if (getenv('PFCOL_GW_BROKEN') === '1') { return false; }
    return [
        'WAN_DHCP' => ['monitorip' => '198.51.100.1', 'status' => 'none', 'delay' => '12.345ms', 'stddev' => '0.8ms', 'loss' => '0.0%'],
        'WAN2_GW'  => ['monitorip' => '', 'status' => 'down', 'delay' => '', 'stddev' => '', 'loss' => '100%'],
    ];
}
function return_gateways_array() {
    return ['WAN_DHCP' => ['interface' => 'vtnet0', 'gateway' => '198.51.100.1', 'isdefaultgw' => true]];
}
PHP);
file_put_contents("{$pfcol_dir}/inc/service-utils.inc", <<<'PHP'
<?php
function get_services() {
    if (getenv('PFCOL_SERVICES_THROW') === '1') { throw new RuntimeException('service list unavailable'); }
    return [
        ['name' => 'unbound', 'description' => 'DNS Resolver'],
        ['name' => 'openvpn', 'description' => 'OpenVPN server', 'id' => 1],
        ['name' => 'openvpn', 'description' => 'OpenVPN client', 'id' => 2],
        ['name' => '', 'description' => 'nameless, skipped'],
        ['name' => 'dpinger'],
    ];
}
function get_service_status($svc) {
    return !(($svc['name'] === 'openvpn' && ($svc['id'] ?? 0) === 2));
}
PHP);
file_put_contents("{$pfcol_dir}/inc/ipsec.inc", <<<'PHP'
<?php
function ipsec_list_sa() {
    return ['con1' => ['state' => 'ESTABLISHED', 'remote-host' => '203.0.113.7'], 'con2' => ['state' => 'CONNECTING']];
}
PHP);
file_put_contents("{$pfcol_dir}/inc/openvpn.inc", <<<'PHP'
<?php
function openvpn_get_active_servers() {
    return [['name' => 'Road warriors', 'conns' => [['common_name' => 'alice']]], ['vpnid' => '2', 'conns' => []]];
}
function openvpn_get_active_clients() {
    return [['name' => 'To HQ', 'status' => 'up', 'remote_host' => 'hq.example.net'], ['name' => 'Backup link', 'status' => 'down']];
}
PHP);

// ---------------------------------------------------------------------------------------------------------------
T::group('Full collection on a simulated pfSense');
[$c, $raw] = pfcol_run($pfcol_dir);
T::ok(is_array($c), 'collector prints one JSON object' . (is_array($c) ? '' : ': ' . substr($raw, 0, 200)));
$c = is_array($c) ? $c : [];
$pl = $c['platform'] ?? [];
T::eq('pfsense', $pl['family'] ?? null, 'platform family');
T::eq('pfsense-agent', $pl['agent_flavor'] ?? null, 'agent flavor');
T::eq('14.0-CURRENT', $pl['base_version'] ?? null, 'base version from freebsd-version');
T::eq('23.3', $pl['config_version'] ?? null, 'config version read from config.xml (no config_get_path)');
T::eq(['pfSense-2.7.2', 'pfSense-base-2.7.2', 'wireguard-tools-1.0', 'strongswan-5.9.11', 'nexus-agent-1.0', 'openvpn-2.6.8'],
    $pl['packages'] ?? null, 'only platform-relevant packages are reported (nginx left out)');
T::ok(($pl['probes']['pfsense_config_restore'] ?? null) === true, 'config_restore() probe seen through config.lib.inc');
T::ok(($pl['probes']['config_get_path'] ?? null) === false, 'config_get_path probe false on an older pfSense');
T::ok(($pl['probes']['netgate_nexus_pkg'] ?? null) === true, 'Nexus package recorded as present');

T::group('System section');
T::eq('198.51.100.10', $c['wan_ip'] ?? null, 'WAN address from the default-route interface');
T::eq('vtnet0', $c['wan_interfaces'] ?? null, 'WAN interface from route');
T::eq('255.255.255.0', $c['wan_netmask'] ?? null, 'hex netmask converted to dotted form');
T::eq('198.51.100.1', $c['wan_gateway'] ?? null, 'WAN gateway from route');
T::eq('192.168.50.1', $c['lan_ip'] ?? null, 'LAN address named by pfSense config');
T::eq('255.255.255.0', $c['lan_netmask'] ?? null, 'LAN /24 mask');
T::eq('192.168.50.0', $c['lan_network'] ?? null, 'LAN network computed from address and prefix');
T::eq('2001:db8::10', $c['ipv6_address'] ?? null, 'first global IPv6 address (link-local and loopback skipped)');
T::eq('pf-test.example.net', $c['hostname'] ?? null, 'hostname');
T::eq('12 days', $c['uptime'] ?? null, 'uptime trimmed');
$st = $c['system_stats'] ?? [];
T::eq(0.52, $st['cpu_load_1min'] ?? null, '1-minute load');
T::eq(0.31, $st['cpu_load_15min'] ?? null, '15-minute load');
T::eq(4096, $st['memory_total_mb'] ?? null, 'physical memory in MB');
T::eq(633, $st['memory_used_mb'] ?? null, 'active+inactive+laundry pages in MB');
T::eq(15, $st['memory_percent'] ?? null, 'memory percent');
T::eq(20, $st['disk_total_gb'] ?? null, 'disk size in GB');
T::eq(5, $st['disk_used_gb'] ?? null, 'disk used in GB');
T::eq(25, $st['disk_percent'] ?? null, 'disk percent');
T::eq(['interface' => 'vtnet0', 'bytes_in' => 987654321, 'bytes_out' => 123456789, 'packets_in' => 123456, 'packets_out' => 65432],
    $c['traffic_stats'] ?? null, 'WAN counters from the netstat link line');

T::group('Health: gateways and services');
$h = $c['health'] ?? [];
$gws = array_column($h['gateways'] ?? [], null, 'name');
T::eq('online', $gws['WAN_DHCP']['status'] ?? null, "pfSense status 'none' reported as online");
T::eq(12.345, $gws['WAN_DHCP']['latency_ms'] ?? null, 'latency parsed from "12.345ms"');
T::eq(0.8, $gws['WAN_DHCP']['stddev_ms'] ?? null, 'stddev parsed');
T::ok(($gws['WAN_DHCP']['is_default'] ?? null) === true && ($gws['WAN_DHCP']['interface'] ?? null) === 'vtnet0', 'default gateway and interface from the definitions');
T::eq('down', $gws['WAN2_GW']['status'] ?? null, 'down gateway stays down');
T::ok(array_key_exists('latency_ms', $gws['WAN2_GW'] ?? []) && $gws['WAN2_GW']['latency_ms'] === null, 'empty delay is unknown (null), not zero');
T::ok((float)($gws['WAN2_GW']['loss_percent'] ?? -1) === 100.0, 'loss parsed');
T::ok(array_key_exists('monitor', $gws['WAN2_GW'] ?? []) && $gws['WAN2_GW']['monitor'] === null
    && array_key_exists('address', $gws['WAN2_GW']) && $gws['WAN2_GW']['address'] === null, 'missing monitor/address are null');
$svc = array_column($h['services'] ?? [], null, 'name');
T::eq(['dpinger', 'openvpn', 'unbound'], array_keys($svc), 'services sorted, nameless entries skipped, duplicates merged');
T::ok(($svc['openvpn']['running'] ?? null) === false, 'a service with one stopped instance is not running');
T::ok(($svc['unbound']['running'] ?? null) === true, 'running service');
T::ok(array_key_exists('description', $svc['dpinger'] ?? []) && $svc['dpinger']['description'] === null, 'missing description is null');

T::group('Health: VPN, CARP and certificates');
$vpn = $h['vpn'] ?? [];
$byName = [];
foreach ($vpn as $t) {
    $byName[$t['type'] . '/' . $t['name']] = $t;
}
T::eq('up', $byName['ipsec/con1']['status'] ?? null, 'established IPsec SA is up');
T::eq('203.0.113.7', $byName['ipsec/con1']['peer'] ?? null, 'IPsec remote host');
T::eq('down', $byName['ipsec/con2']['status'] ?? null, 'connecting IPsec SA is down');
T::eq('up', $byName['openvpn/Road warriors']['status'] ?? null, 'OpenVPN server with connections is up');
T::eq('down', $byName['openvpn/2']['status'] ?? null, 'OpenVPN server named by vpnid, no connections: down');
T::eq('up', $byName['openvpn/To HQ']['status'] ?? null, 'OpenVPN client status up');
T::eq('hq.example.net', $byName['openvpn/To HQ']['peer'] ?? null, 'OpenVPN client remote host');
T::eq('down', $byName['openvpn/Backup link']['status'] ?? null, 'OpenVPN client status down');
$carp = $h['carp'] ?? [];
T::eq([
    ['vhid' => '3', 'state' => 'MASTER', 'interface' => 'vtnet1', 'advbase' => 1, 'advskew' => 0],
    ['vhid' => '4', 'state' => 'BACKUP', 'interface' => 'vtnet1', 'advbase' => 2, 'advskew' => 100],
], $carp['vhids'] ?? null, 'CARP VHIDs with interface, state, advbase and advskew');
T::eq('192.168.50.2', $carp['peer_host'] ?? null, 'HA sync peer');
$certs = array_column($h['certificates'] ?? [], null, 'refid');
T::eq(['webcert01', 'other02', 'ca01'], array_keys($certs), 'certificates and CAs listed, entries without refid skipped');
T::eq('yes', $certs['webcert01']['in_use'] ?? null, 'the GUI certificate is in use');
T::eq('no', $certs['other02']['in_use'] ?? null, 'another certificate is not');
T::eq('pf-test.example.net', $certs['webcert01']['subject'] ?? null, 'subject CN parsed from the public certificate');
T::eq($pfcol_parsed['validTo_time_t'], $certs['webcert01']['not_after'] ?? null, 'expiry parsed');
T::ok(!array_key_exists('subject', $certs['ca01'] ?? []) && ($certs['ca01']['type'] ?? null) === 'ca', 'an unparsable CA is listed without parsed fields');
$keyBody = trim(preg_replace('/-----[^-]+-----/', '', $pfcol_prv));
T::ok(strpos($raw, 'PRIVATE KEY') === false && strpos($raw, base64_encode($pfcol_prv)) === false
    && strpos($raw, substr(str_replace("\n", '', $keyBody), 0, 40)) === false, 'the private key never appears in the payload');

T::group('Variants: config_get_path, --platform-only, failing collectors');
[$c2] = pfcol_run($pfcol_dir, [], ['PFCOL_CONFIG_GET_PATH' => '1', 'PFCOL_SERVICES_THROW' => '1', 'PFCOL_GW_BROKEN' => '1']);
T::ok(($c2['platform']['probes']['config_get_path'] ?? null) === true, 'config_get_path probe true on pfSense 2.7+');
T::eq('23.3', $c2['platform']['config_version'] ?? null, 'config read through config_get_path');
T::eq('192.168.50.0', $c2['lan_network'] ?? null, 'LAN network through config_get_path');
T::ok(!array_key_exists('services', $c2['health'] ?? ['services' => 1]), 'a collector that throws is omitted (unknown), not reported empty');
T::ok(!array_key_exists('gateways', $c2['health'] ?? ['gateways' => 1]), 'a gateway API that fails is omitted');
T::ok(isset($c2['health']['vpn'], $c2['health']['carp']), 'the other collectors still report');
[$c3] = pfcol_run($pfcol_dir, ['--platform-only']);
T::ok(is_array($c3) && array_keys($c3) === ['platform'], '--platform-only prints just the platform block');

// Not pfSense at all and no tools: every pfSense-only section is unknown.
$pfcol_bare = $pfcol_dir . '/bare';
@mkdir($pfcol_bare . '/bin', 0700, true);
@mkdir($pfcol_bare . '/inc', 0700, true);
pfcol_tool($pfcol_bare, 'ifconfig', '');
pfcol_tool($pfcol_bare, 'route', '');
[$c4] = pfcol_run($pfcol_bare);
T::ok(is_array($c4), 'collector still prints JSON off-pfSense');
$h4 = $c4['health'] ?? null;
T::ok(is_array($h4) && !isset($h4['gateways']) && !isset($h4['services']) && !isset($h4['carp']) && !isset($h4['certificates']),
    'gateways, services, CARP and certificates are unknown without pfSense');
T::eq(['interface' => 'unknown', 'bytes_in' => 0, 'bytes_out' => 0, 'packets_in' => 0, 'packets_out' => 0],
    $c4['traffic_stats'] ?? null, 'no default route: traffic interface unknown');
T::eq('', $c4['lan_ip'] ?? null, 'no pfSense config: no guessed LAN address');

T::group('Vulnerable packages (pfSense agent 1.0.3)');
// pkg audit never runs inside a check-in: daemon(8) detaches it. The stand-in daemon runs the job at once, so one
// collection both starts the refresh and reports its result; the real one returns immediately.
$auditRaw = (string)file_get_contents(TEST_ROOT . '/tests/fixtures/agent/pkg-audit-raw.json');
$pkgOut = "pfSense-2.7.2\npfSense-base-2.7.2\nwireguard-tools-1.0\nnginx-1.24\nstrongswan-5.9.11\nnexus-agent-1.0\nopenvpn-2.6.8";
pfcol_tool($pfcol_dir, 'pkg', ['audit -F -q --raw=json' => $auditRaw, '*' => $pkgOut]);
file_put_contents("{$pfcol_dir}/bin/daemon", "#!/bin/sh\n[ \"\$1\" = -f ] && shift\necho \"\$*\" >> " . escapeshellarg("{$pfcol_dir}/daemon.log") . "\nexec \"\$@\"\n");
chmod("{$pfcol_dir}/bin/daemon", 0755);
$cache = "{$pfcol_dir}/audit/pkg_audit.json";
[$v1] = pfcol_run($pfcol_dir, [], ['OPNMGR_AUDIT_FILE' => $cache]);
$vul = $v1['health']['vulns'] ?? null;
T::ok(is_array($vul) && $vul['source'] === 'pkg-audit' && is_int($vul['checked_at']), 'the audit result is reported as health.vulns, in the OPNsense agent\'s format');
T::eq(['curl', 'py311-cryptography'], array_column($vul['packages'] ?? [], 'name'), 'the vulnerable packages, by name');
T::ok(($vul['packages'][0]['version'] ?? '') === '8.10.1' && ($vul['packages'][0]['issues'][1]['cves'] ?? []) === ['CVE-2099-00002', 'CVE-2099-00003']
      && stripos((string)($vul['packages'][0]['issues'][1]['url'] ?? ''), 'vuxml.freebsd.org') !== false, 'with versions, CVEs and the advisory link');
T::ok(str_contains((string)@file_get_contents("{$pfcol_dir}/daemon.log"), 'pkg audit -F -q --raw=json'), 'the audit was started through daemon(8), detached from the check-in');
require_once TEST_ROOT . '/inc/firewall_vulns.php';
$norm = vulns_normalise($vul);
T::ok($norm !== null && count($norm['rows']) === 3, 'the manager\'s ingestion accepts it (3 package/advisory rows)');
@unlink("{$pfcol_dir}/daemon.log");
[$v2] = pfcol_run($pfcol_dir, [], ['OPNMGR_AUDIT_FILE' => $cache]);
T::ok(!is_file("{$pfcol_dir}/daemon.log") && ($v2['health']['vulns']['packages'][0]['name'] ?? '') === 'curl', 'a fresh cache is reported without starting another audit');
// A failing audit (no JSON) never replaces the good result, and is retried only after an hour.
touch($cache, time() - 7 * 3600);
pfcol_tool($pfcol_dir, 'pkg', ['audit -F -q --raw=json' => 'pkg: cannot fetch vuln.xml', '*' => $pkgOut]);
@unlink($cache . '.attempt');
[$v3] = pfcol_run($pfcol_dir, [], ['OPNMGR_AUDIT_FILE' => $cache]);
T::ok(($v3['health']['vulns']['packages'][0]['name'] ?? '') === 'curl' && !is_file($cache . '.tmp'), 'a failed audit keeps the previous result');
@unlink("{$pfcol_dir}/daemon.log");
pfcol_run($pfcol_dir, [], ['OPNMGR_AUDIT_FILE' => $cache]);
T::ok(!is_file("{$pfcol_dir}/daemon.log"), 'and is not retried on every check-in (one attempt per hour)');
// Clean system, and no cache at all.
pfcol_tool($pfcol_dir, 'pkg', ['audit -F -q --raw=json' => (string)file_get_contents(TEST_ROOT . '/tests/fixtures/agent/pkg-audit-raw-clean.json'), '*' => $pkgOut]);
$cache2 = "{$pfcol_dir}/audit2/pkg_audit.json";
[$v4] = pfcol_run($pfcol_dir, [], ['OPNMGR_AUDIT_FILE' => $cache2]);
T::eq([], $v4['health']['vulns']['packages'] ?? null, 'a clean audit is an explicit empty list');
[$v5] = pfcol_run($pfcol_dir, [], ['OPNMGR_AUDIT_FILE' => "{$pfcol_dir}/none/pkg_audit.json", 'OPNMGR_AUDIT_NO_REFRESH' => '1']);
T::ok(!array_key_exists('vulns', $v5['health'] ?? []), 'no result yet: the section is omitted (unknown), never reported as clean');


T::group('pfSense agent 1.0.4: DHCP LAN, CPU, resolver, package and firmware updates');
$st = "{$pfcol_dir}/state";
@mkdir($st, 0700, true);
pfcol_tool($pfcol_dir, 'drill', ['*' => ";; ->>HEADER<<- opcode: QUERY, rcode: NOERROR, id: 1\n;; Query time: 7 msec"]);
[$d1] = pfcol_run($pfcol_dir, [], ['PFCOL_LAN_DHCP' => '1', 'OPNMGR_STATE_DIR' => $st, 'OPNMGR_NO_BG_REFRESH' => '1']);
T::eq(['192.168.60.7', '255.255.255.0', '192.168.60.0'], [$d1['lan_ip'] ?? null, $d1['lan_netmask'] ?? null, $d1['lan_network'] ?? null],
    'a DHCP LAN is read from its interface (config holds "dhcp")');
T::ok(is_file("{$st}/cpu_state.json"), 'cpu: the kern.cp_time sample is kept for the next check-in');
pfcol_tool($pfcol_dir, 'sysctl', [
    '-n vm.loadavg' => '{ 0.52 0.40 0.31 }', '-n hw.physmem' => '4294967296', '-n vm.stats.vm.v_active_count' => '100000',
    '-n vm.stats.vm.v_inactive_count' => '50000', '-n vm.stats.vm.v_laundry_count' => '12144', '-n hw.pagesize' => '4096',
    '-n kern.cp_time' => '1600 0 800 100 9500', '-n hw.ncpu' => '4']);
[$d2] = pfcol_run($pfcol_dir, [], ['OPNMGR_STATE_DIR' => $st, 'OPNMGR_NO_BG_REFRESH' => '1']);
T::eq([45.0, 4], [(float)($d2['health']['cpu']['percent'] ?? -1), $d2['health']['cpu']['cores'] ?? null], 'cpu: busy share between two kern.cp_time samples (900 of 2000 ticks), 4 cores');
T::eq([true, 7], [$d2['health']['dns']['ok'] ?? null, $d2['health']['dns']['ms'] ?? null], 'dns: the local resolver answered, timed');
pfcol_tool($pfcol_dir, 'drill', ['*' => ";; ->>HEADER<<- opcode: QUERY, rcode: SERVFAIL, id: 1\n;; Query time: 1 msec"]);
[$d3] = pfcol_run($pfcol_dir, [], ['OPNMGR_STATE_DIR' => $st, 'OPNMGR_NO_BG_REFRESH' => '1']);
T::eq(false, $d3['health']['dns']['ok'] ?? null, 'dns: SERVFAIL (no upstream) is reported as failing');
T::ok(!array_key_exists('packages', $d3['health'] ?? []) && !array_key_exists('updates_available', $d3), 'no package or firmware check yet: both unknown');
file_put_contents("{$st}/pkg_upgrade.txt", "Updating pfSense repository catalogue...\nThe following 2 package(s) will be affected:\n\nInstalled packages to be UPGRADED:\n\tcurl: 8.10.0 -> 8.11.1\n\tsudo: 1.9.15 -> 1.9.16\n\nNumber of packages to be upgraded: 2\n");
file_put_contents("{$st}/firmware_check.txt", ">>> Updating repositories metadata... done.\n2.9.3 version of pfSense is available\n");
[$d4] = pfcol_run($pfcol_dir, [], ['OPNMGR_STATE_DIR' => $st, 'OPNMGR_NO_BG_REFRESH' => '1']);
T::eq(['curl', 'sudo'], array_column($d4['health']['packages']['packages'] ?? [], 'name'), 'packages: pending upgrades from the cached pkg upgrade -n');
T::eq([true, '2.9.3'], [$d4['updates_available'] ?? null, $d4['available_version'] ?? null], 'firmware: an available version from pfSense-upgrade -c');
T::ok(is_int($d4['updates_checked_at'] ?? null), 'firmware: with the time it was checked');
file_put_contents("{$st}/firmware_check.txt", "Your system is up to date\n");
[$d5] = pfcol_run($pfcol_dir, [], ['OPNMGR_STATE_DIR' => $st, 'OPNMGR_NO_BG_REFRESH' => '1']);
T::eq(false, $d5['updates_available'] ?? null, 'firmware: up to date');
file_put_contents("{$st}/firmware_check.txt", "pfSense-repoc-static: failed to fetch the repo data\nfailed to update the repository settings!!!\n");
[$d6] = pfcol_run($pfcol_dir, [], ['OPNMGR_STATE_DIR' => $st, 'OPNMGR_NO_BG_REFRESH' => '1']);
T::ok(!array_key_exists('updates_available', $d6), 'firmware: a failed check (no network) stays unknown, never "up to date"');
$src = (string)file_get_contents(TEST_ROOT . '/agent/pfsense/opnmgr_collect.php');
T::ok(str_contains($src, "bg_refresh(\$file, 'pkg upgrade -n'") && str_contains($src, "bg_refresh(\$file, '/usr/local/sbin/pfSense-upgrade -c'"),
    'both slow checks run detached (bg_refresh), never inside a check-in');
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/agent/pfsense/opnmgr_agent.rc'), 'daemon -f -r'), 'the rc script detaches the agent (daemon -f)');

exit(T::summary());
