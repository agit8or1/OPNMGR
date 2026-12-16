<?php
/**
 * Run the OPNsense agent's real check-in loop (agent.sh + health_collect.py) on Linux against stubbed FreeBSD tools,
 * and count what it starts (roadmap agent.checkin_efficiency).
 *
 * A copy of the agent's script directory is made with its fixed paths (/var/db/opnmanager_agent, /conf/config.xml,
 * /usr/local/etc, /var/log, /var/run, /usr/local/bin/python3, /usr/local/bin/curl, /usr/local/sbin/configctl,
 * /sbin/sysctl, /sbin/pfctl, the PATH line) pointed into a scratch directory. PATH then holds only stubs:
 *
 *   - FreeBSD tools answer from tests/fixtures/agent/freebsd/ (ifconfig, netstat, route, sysctl, pfctl, configctl,
 *     opnsense-update, opnsense-version, freebsd-version, pkg, ping, drill, stat, md5, kenv, uptime, hostname, df);
 *   - every other external command the agent uses is a wrapper that logs its name and execs the real tool;
 *   - curl records each POST body and answers with the canned manager response;
 *   - sleep returns at once, and the check-in loop's own sleep (>= 30 s) ends the run after N check-ins.
 *
 * Every stub logs one line per invocation to calls.log, so counts are exact and do not depend on the machine. Python
 * interpreters are python3 (the agent's own calls) plus configctl, which is a Python script on OPNsense.
 *
 *   php tests/lib/agent_harness.php <agent script dir> [check-ins]     prints the measurement as JSON
 */

const AH_REAL_TOOLS = ['sed', 'awk', 'grep', 'head', 'tail', 'cut', 'tr', 'cat', 'date', 'wc', 'paste', 'sort', 'mkdir', 'chmod',
                       'rm', 'mv', 'cp', 'touch', 'mktemp', 'find', 'od', 'base64', 'env', 'openssl', 'dirname', 'basename', 'timeout',
                       'ls', 'id', 'kill', 'tee', 'uniq', 'xargs', 'expr', 'test', 'printf', 'echo', 'true', 'false', 'ln', 'sha256sum',
                       'md5sum', 'install', 'tar', 'chown', 'readlink', 'which', 'nice', 'gzip', 'logger', 'sh', 'python3', 'bc'];

/**
 * Build a harness directory for the agent scripts in $srcDir. Options:
 *   checkins     check-ins to run before the loop's sleep ends the run (default 2)
 *   ping_fail    host names whose ping gets no answer
 *   updates      'none' (opnsense-update -c exits 1) or a version string it reports
 *   response     the manager's JSON response (default {"success":true}); responses: [n => JSON] for POST n
 *   pkg_list     packages health_collect.py's last pkg upgrade -n found (default none)
 *   hooks        [n => sh script] run after check-in n (e.g. to touch config.xml or change the version)
 *   creds/pinned whether the agent holds API credentials / a pinned release key (default both)
 */
function ah_prepare(string $srcDir, string $T, array $opt = []): array
{
    $fx = dirname(__DIR__) . '/fixtures/agent';
    foreach (['bin', 'state', 'etc', 'log', 'run', 'scripts', 'out', 'log/filter'] as $d) {
        @mkdir("$T/$d", 0700, true);
    }
    $map = [
        'PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin' => "PATH=$T/bin",
        '/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent' => "$T/scripts",
        '/var/db/opnmanager_agent' => "$T/state",
        '/usr/local/opnsense/version/core' => "$T/version_core",
        '/var/db/pkg/local.sqlite' => "$T/pkg_local.sqlite",
        '/usr/local/bin/python3' => "$T/bin/python3",
        '/usr/local/bin/curl' => "$T/bin/curl",
        '/usr/local/sbin/configctl' => "$T/bin/configctl",
        '/usr/local/etc/' => "$T/etc/",
        '/var/log/' => "$T/log/",
        '/var/run/' => "$T/run/",
        '/conf/config.xml' => "$T/config.xml",
        '/sbin/sysctl' => "$T/bin/sysctl",
        '/sbin/pfctl' => "$T/bin/pfctl",
        '/usr/sbin/service' => "$T/bin/service",
        '/tmp/rules.debug' => "$T/rules.debug",
        '/etc/resolv.conf' => "$T/resolv.conf",
        '/root/.ssh' => "$T/ssh",
    ];
    foreach (glob(rtrim($srcDir, '/') . '/*.{sh,py}', GLOB_BRACE) as $f) {
        $s = strtr((string)file_get_contents($f), $map);
        file_put_contents("$T/scripts/" . basename($f), $s);
        chmod("$T/scripts/" . basename($f), 0700);
    }
    copy("$fx/freebsd/config.xml", "$T/config.xml");
    // netstat_ibn: interface counters (default: the fixture); link_counter: a previous link-layer reading per interface.
    file_put_contents("$T/netstat-ibn.txt", $opt['netstat_ibn'] ?? (string)file_get_contents("$fx/freebsd/netstat-ibn.txt"));
    foreach ($opt['link_counter'] ?? [] as $if => $v) {
        file_put_contents("$T/state/link_counter_$if", "$v\n");
    }
    file_put_contents("$T/resolv.conf", "search example.net\nnameserver 127.0.0.1\nnameserver 192.0.2.53\n");
    file_put_contents("$T/version_core", '{"product_version":"26.7.11"}');
    file_put_contents("$T/pkg_local.sqlite", 'pkgdb');
    file_put_contents("$T/rules.debug", "pass in quick on em1 all label \"lan\"\n");
    file_put_contents("$T/etc/opnmanager_hardware_id", "0123456789abcdef0123456789abcdef\n");
    file_put_contents("$T/state/althostnames_configured", '');
    // The steady state of an enrolled 1.9.5+ agent: credentials held (every POST is signed) and a release key pinned.
    if ($opt['creds'] ?? true) {
        file_put_contents("$T/etc/opnmanager_api_key", 'harness-api-key');
        file_put_contents("$T/etc/opnmanager_api_secret", 'harness-api-secret');
        chmod("$T/etc/opnmanager_api_secret", 0600);
    }
    if ($opt['pinned'] ?? true) {
        file_put_contents("$T/etc/opnmanager_release_pubkey", base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair())) . "\n");
    }
    // A first CPU sample and fresh package/audit results, so nothing sleeps or starts the background refresher.
    file_put_contents("$T/state/cpu_state.json", json_encode(['cp_time' => [100, 0, 100, 0, 800]]));
    // pkg_list: what health_collect.py's background pkg upgrade -n found (default: nothing to upgrade, matching the
    // pkg stub's own answer).
    file_put_contents("$T/state/pkg_updates.json", json_encode(['checked_at' => time(), 'source' => 'pkg', 'packages' => $opt['pkg_list'] ?? []]));
    file_put_contents("$T/state/pkg_audit.json", json_encode(['checked_at' => time(), 'source' => 'pkg-audit', 'packages' => []]));
    file_put_contents("$T/response.json", $opt['response'] ?? '{"success":true}');
    file_put_contents("$T/ping_fail", implode("\n", $opt['ping_fail'] ?? []) . "\n");
    file_put_contents("$T/updates", ($opt['updates'] ?? 'none') . "\n");
    file_put_contents("$T/checkins", (string)($opt['checkins'] ?? 2));
    file_put_contents("$T/opnsense_version", "26.7.11\n");
    // hooks: [n => shell script] run (with /bin/sh, in the scratch directory) after check-in n, before check-in n + 1.
    foreach ($opt['hooks'] ?? [] as $n => $script) {
        file_put_contents("$T/hook.$n", "cd " . escapeshellarg($T) . "\n" . $script . "\n");
    }
    // responses: [n => JSON] the manager's answer to POST n (default: response).
    foreach ($opt['responses'] ?? [] as $n => $json) {
        file_put_contents("$T/response.$n.json", $json);
    }

    $log = "$T/calls.log";
    // The real tools behind the counting wrappers (absolute paths); the stubs log with shell builtins only.
    $real = [];
    foreach (AH_REAL_TOOLS as $n) {
        $p = trim((string)shell_exec('command -v ' . escapeshellarg($n) . ' 2>/dev/null'));
        if ($p !== '' && $p[0] === '/') {
            $real[$n] = $p;
        }
    }
    $stub = function (string $name, string $body) use ($T, $log) {
        // One short write per call (atomic with O_APPEND, so parallel pipeline members do not interleave): the name and
        // the first argument, cut at a newline.
        file_put_contents("$T/bin/$name", "#!/bin/sh\n_a=\"\${1%%\n*}\"; printf '%s %.60s\\n' $name \"\$_a\" >> $log\n$body\n");
        chmod("$T/bin/$name", 0700);
    };
    foreach ($real as $n => $p) {
        if (in_array($n, ['test', 'printf', 'echo', 'true', 'false', 'kill'], true)) {
            continue;   // shell builtins in /bin/sh; an external copy is never what the agent runs
        }
        $stub($n, 'exec ' . escapeshellarg($p) . ' "$@"');
    }
    $py = $real['python3'] ?? '/usr/bin/python3';
    $sed = $real['sed'] ?? '/usr/bin/sed';
    $cat = $real['cat'] ?? '/bin/cat';
    $grep = $real['grep'] ?? '/bin/grep';
    $f = "$fx/freebsd";
    $stub('python3', 'exec ' . escapeshellarg($py) . ' "$@"');
    $stub('ifconfig', "if [ -n \"\$1\" ]; then $sed -n \"/^\$1:/,/^[a-z]/{/^\$1:/p;/^[a-z]/!p;}\" $f/ifconfig.txt; else $cat $f/ifconfig.txt; fi");
    $stub('netstat', "case \"\$*\" in *libxo*) exit 1 ;; *-ibn*) $cat $T/netstat-ibn.txt ;; *-rn*) $cat $f/netstat-rn.txt ;; esac");
    $stub('route', 'printf "   route to: default\ndestination: default\n    gateway: 203.0.113.1\n  interface: em0\n"');
    $stub('sysctl', <<<SH
n=0; [ "\$1" = "-n" ] && { n=1; shift; }
for o in "\$@"; do
  case "\$o" in
    vm.loadavg) v='{ 0.21 0.18 0.15 }' ;; hw.physmem) v=8589934592 ;; hw.pagesize) v=4096 ;; hw.ncpu) v=4 ;;
    vm.stats.vm.v_active_count) v=200000 ;; vm.stats.vm.v_inactive_count) v=150000 ;; vm.stats.vm.v_laundry_count) v=10000 ;;
    kern.cp_time) c=\$(( \$($cat $T/cp_ticks 2>/dev/null || echo 0) + 100 )); echo \$c > $T/cp_ticks; v="\$((1000 + c)) 0 \$((1000 + c / 2)) 0 \$((9000 + c * 4))" ;; kern.boottime) v='{ sec = 1765000000, usec = 0 } Sat Dec  6 05:46:40 2025' ;;
    *) echo "sysctl: unknown oid '\$o'" >&2; continue ;;
  esac
  if [ \$n = 1 ]; then echo "\$v"; else echo "\$o: \$v"; fi
done
SH);
    $stub('pfctl', "case \"\$*\" in *-vvsI*) printf 'em0\\n\\tIn4/Pass:    [ Packets: 100  Bytes: 2000 ]\\n\\tOut4/Pass:   [ Packets: 50   Bytes: 1000 ]\\n' ;; esac");
    $stub('configctl', <<<SH
case "\$*" in
  "interface gateways status") echo '{"WAN_DHCP":{"name":"WAN_DHCP","interface":"em0","address":"203.0.113.1","monitor":"203.0.113.1","status_translated":"Online","delay":"5.1 ms","stddev":"0.3 ms","loss":"0.0 %","defaultgw":true}}' ;;
  "service list") echo '[{"name":"unbound","description":"Unbound DNS","status":"unbound is running as pid 123."},{"name":"sshd","description":"Secure Shell","status":"sshd is running as pid 99."}]' ;;
  "openvpn connections") echo '{}' ;;
  "ipsec status") echo '{}' ;;
  *) echo '{}' ;;
esac
SH);
    $stub('opnsense-update', "[ \"\$1\" = -c ] || exit 1; u=\$($cat $T/updates); [ \"\$u\" = none ] && exit 1; echo \"\$u\"; exit 0");
    $stub('opnsense-version', "v=\$($cat $T/opnsense_version); case \"\$1\" in -v) echo \"\$v\" ;; *) echo \"OPNsense \$v (amd64)\" ;; esac");
    $stub('freebsd-version', 'echo 14.3-RELEASE-p5');
    $stub('pkg', "case \"\$1\" in query) printf 'opnsense-26.7.11\\nos-opnmanager-agent-1.9.8\\nwireguard-tools-1.0\\nunbound-1.26.2\\n' ;; upgrade) $cat $fx/pkg-upgrade-n-current.txt ;; audit) echo '{\"pkg_count\":0}' ;; *) exit 1 ;; esac");
    $stub('ping', "for a in \"\$@\"; do h=\"\$a\"; done; echo \"\$h\" >> $T/pings; if $grep -qxF \"\$h\" $T/ping_fail; then exit 2; fi; "
        . "printf 'PING %s: 56 data bytes\\n\\n--- ping statistics ---\\n3 packets transmitted, 3 packets received, 0.0%% packet loss\\nround-trip min/avg/max/stddev = 11.1/12.345/13.2/0.4 ms\\n' \"\$h\"");
    $stub('drill', 'printf ";; ->>HEADER<<- opcode: QUERY, rcode: NOERROR, id: 1\n;; Query time: 9 msec\n"');
    $real['stat'] = $real['stat'] ?? trim((string)shell_exec('command -v stat'));
    $stub('stat', 'for a in "$@"; do f="$a"; done; case "$*" in *%z*) ' . $real['stat'] . ' -c %s "$f" ;; *%m*) ' . $real['stat'] . ' -c %Y "$f" ;; *) exit 1 ;; esac');
    $stub('md5', ($real['md5sum'] ?? 'md5sum') . ' | ' . ($real['cut'] ?? 'cut') . ' -c1-32');
    $stub('kenv', 'exit 1');
    $stub('uptime', 'echo " 9:41AM  up 5 days,  3:42, 1 user, load averages: 0.21, 0.18, 0.15"');
    $stub('hostname', 'echo fw-test.example.net');
    $stub('df', "printf 'Filesystem 1024-blocks Used Avail Capacity Mounted on\\n/dev/gpt/rootfs 30000000 7500000 22500000 25%% /\\n'");
    $stub('curl', <<<SH
n=\$(( \$($cat $T/posts 2>/dev/null || echo 0) + 1 )); echo \$n > $T/posts
prev=""; for a in "\$@"; do [ "\$prev" = "-H" ] && case "\$a" in @*) $cat "\${a#@}" > $T/out/headers.\$n ;; esac; prev="\$a"; done
$cat > $T/out/payload.\$n
if [ -f $T/response.\$n.json ]; then $cat $T/response.\$n.json; else $cat $T/response.json; fi
SH);
    $stub('sleep', "case \"\$1\" in ''|*[!0-9]*) exit 0 ;; esac; [ \"\$1\" -lt 30 ] && exit 0; "
        . "c=\$(( \$($cat $T/sleeps 2>/dev/null || echo 0) + 1 )); echo \$c > $T/sleeps; "
        . "echo \"--- check-in \$c done\" >> $log; [ -f $T/hook.\$c ] && /bin/sh $T/hook.\$c; [ \$c -ge \$($cat $T/checkins) ] && kill -TERM \$PPID; exit 0");
    foreach (['service', 'wg', 'swanctl', 'nohup', 'fetch', 'iperf3', 'sha256', 'daemon'] as $n) {
        $stub($n, 'exit 1');
    }
    return ['T' => $T, 'log' => $log];
}

/** Run the prepared agent; returns timing, per-check-in call counts and the posted payloads. */
function ah_run(array $h, int $timeout = 60): array
{
    $T = $h['T'];
    $sh = file_exists('/bin/dash') ? '/bin/dash' : '/bin/sh';
    $t0 = microtime(true);
    $p = proc_open([$sh, "$T/scripts/agent.sh"], [0 => ['file', '/dev/null', 'r'], 1 => ['file', "$T/stdout", 'w'], 2 => ['file', "$T/stderr", 'w']], $pipes,
                   $T, ['PATH' => "$T/bin", 'HOME' => $T, 'LANG' => 'C']);
    $timedOut = false;
    while (($st = proc_get_status($p))['running']) {
        if (microtime(true) - $t0 > $timeout) {
            $timedOut = true;
            proc_terminate($p, 9);
            break;
        }
        usleep(20000);
    }
    proc_close($p);
    $wall = microtime(true) - $t0;
    // Per check-in: the calls between the "check-in N done" markers. The first block includes start-up.
    $blocks = [[]];
    foreach (file($h['log'], FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (str_starts_with($line, '--- check-in')) {
            $blocks[] = [];
            continue;
        }
        $blocks[count($blocks) - 1][] = $line;
    }
    array_pop($blocks);   // after the last marker: nothing but the kill
    $per = [];
    foreach ($blocks as $b) {
        $by = [];
        foreach ($b as $line) {
            $n = strtok($line, ' ');
            $by[$n] = ($by[$n] ?? 0) + 1;
        }
        arsort($by);
        $per[] = ['total' => count($b), 'python' => ($by['python3'] ?? 0) + ($by['configctl'] ?? 0), 'by' => $by, 'lines' => $b];
    }
    $payloads = [];
    for ($i = 1; is_file("$T/out/payload.$i"); $i++) {
        $payloads[] = (string)file_get_contents("$T/out/payload.$i");
    }
    return ['wall_s' => round($wall, 3), 'timed_out' => $timedOut, 'checkins' => $per, 'payloads' => $payloads,
            'pings' => file("$T/pings", FILE_IGNORE_NEW_LINES) ?: [],
            'stderr' => (string)@file_get_contents("$T/stderr"), 'agent_log' => (string)@file_get_contents("$T/log/opnmanager_agent.log")];
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['argv'][0] ?? '') === __FILE__) {
    $src = $argv[1] ?? (dirname(__DIR__, 2) . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent');
    $T = sys_get_temp_dir() . '/opnmgr-ah-' . getmypid();
    $h = ah_prepare($src, $T, ['checkins' => (int)($argv[2] ?? 2)]);
    $r = ah_run($h);
    foreach ($r['checkins'] as &$c) {
        unset($c['lines']);
    }
    unset($c);
    $r['payload_bytes'] = array_map('strlen', $r['payloads']);
    unset($r['payloads']);
    echo json_encode($r, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
    exec('rm -rf ' . escapeshellarg($T));
}
