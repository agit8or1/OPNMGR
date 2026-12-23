<?php

if (!function_exists('opnmgr_detached_shell')) {
    /**
     * Run $cmd detached from the calling process group (3.137.0): daemon(8) -f, falling back to nohup in the
     * background where daemon is missing (as the policy recovery timer already does).
     */
    function opnmgr_detached_shell(string $cmd): string {
        return "daemon -f {$cmd} </dev/null >/dev/null 2>&1 || { nohup {$cmd} </dev/null >/dev/null 2>&1 & }";
    }
}
/**
 * OPNMGR platform adapters.
 *
 * Everything that differs between OPNsense and pfSense goes through one of
 * these. Callers ask the adapter for "the shell that restarts unbound" or "is
 * policy application implemented here"; they never write `configctl` or
 * `pfSsh.php` themselves.
 *
 * An adapter answers null / "unsupported" rather than guessing. Commands that
 * exist only on the other product are listed in foreignTools(), which the
 * delivery gate in platform.php uses to stop legacy endpoints that build their
 * own shell text from bypassing this layer.
 *
 * Sources for the pfSense side (verified against pfsense/pfsense master, not
 * recalled): globals.inc (xml_rootobj 'pfsense', /etc/version,
 * globals.plus.inc on Plus), config.lib.inc (config_restore(), lock()),
 * phpshellsessions/svc and gatewaystatus, service-utils.inc.
 *
 * @since 3.79.0
 */

interface OpnmgrPlatformAdapter {
    /** opnsense | pfsense | unknown */
    public function family(): string;
    public function label(?string $edition = null): string;
    /** Root element of this platform's config.xml. */
    public function configRoot(): ?string;
    /** Absolute path of the live configuration on the firewall. */
    public function configPath(): ?string;
    /** Agent package flavour expected on this platform. */
    public function agentFlavor(): ?string;
    /** Services a structured action may target. */
    public function serviceAllowlist(): array;
    /**
     * Shell for a catalogue action, or null when not implemented here.
     * $params have already been validated against the catalogue.
     */
    public function buildAction(string $action, array $params): ?string;
    /** Why buildAction() returned null for an action, for the UI. */
    public function unsupportedReason(string $action): string;
    /**
     * Implementation status of a capability on this platform, before
     * validation and freshness are considered.
     * @return array{implemented:bool, reason:string, requires_probe?:string}
     */
    public function capabilityImplementation(string $capability, array $firewall): array;
    /** Command-text fragments that only exist on the OTHER product. */
    public function foreignTools(): array;
    /**
     * Shell lines that install $tmpVar (a shell variable holding the path of
     * a validated config file) as the running configuration using the
     * platform's own locked restore mechanism, then reload. Exit non-zero on
     * failure. Null when not implemented.
     */
    /**
     * Shell that installs the configuration in $tmpVar and reloads. $reload (3.137.0): 'full' reloads everything
     * (interfaces, routing, services); 'filter' only the firewall rules and aliases (and cron), for plans that change
     * nothing else. The reload always runs detached (daemon -f, a session of its own), so it cannot be cut short with
     * the agent's process group: on 2026-12-20 a push's rc.reload_all stopped after reconfiguring the WAN and before
     * restoring routing, and the agent lost the manager until the recovery timer (already detached) reverted it.
     */
    public function installConfigShell(string $tmpVar, string $reason, string $reload = 'full'): ?string;
}

abstract class OpnmgrBaseAdapter implements OpnmgrPlatformAdapter {
    /**
     * Read-only: the Ookla servers nearest this firewall, from the checksum-pinned CLI the agent installs for its first
     * Ookla test (3.108.1). Nothing is downloaded or installed here; without the CLI it says so.
     */
    public const SPEEDTEST_SERVERS_SHELL = 'B=/usr/local/opnmgr/bin/speedtest; H=/var/db/opnmgr-ookla; '
        . 'if [ -x "$B" ]; then mkdir -p "$H" && chmod 700 "$H" && HOME="$H" timeout 60 "$B" --accept-license --accept-gdpr -L -f json; '
        . 'else echo \'{"error":"not_installed"}\'; fi';

    public function unsupportedReason(string $action): string {
        return sprintf('"%s" is not implemented for %s', $action, $this->label());
    }

    /** Actions that behave identically on both products (FreeBSD base tools). */
    protected function commonAction(string $action, array $p): ?string {
        return match ($action) {
            'reboot' => sprintf('/sbin/shutdown -r +%d "Reboot requested via OPNManager"', $p['delay_minutes'] ?? 1),
            'ping' => sprintf('/sbin/ping -c %d -t 10 %s', $p['count'] ?? 4, escapeshellarg($p['target'])),
            'traceroute' => '/usr/sbin/traceroute -w 2 -q 1 -m 20 ' . escapeshellarg($p['target']),
            'dns_lookup' => sprintf('/usr/bin/drill %s %s', escapeshellarg($p['target']), escapeshellarg($p['type'] ?? 'A')),
            'interface_list' => '/sbin/ifconfig -a',
            'vpn_probe' => self::vpnProbeShell($p),
            'speedtest_servers' => self::SPEEDTEST_SERVERS_SHELL,
            default => null,
        };
    }

    /**
     * Shell for one bounded VPN probe. FreeBSD base tools only, so it is the
     * same on OPNsense and pfSense. Every value is escapeshellarg()'d; the
     * numeric ones are already range-checked by validate_action_params().
     * The exit status is echoed because the agent reports every command as
     * completed regardless of how it ended.
     *
     * @param array $p method (icmp|tcp|udp|traceroute), target, source?, port?, size?
     */
    public static function vpnProbeShell(array $p): string {
        $src = !empty($p['source']) ? ' -s ' . escapeshellarg($p['source']) : '';
        $dst = escapeshellarg($p['target']);
        $cmd = match ($p['method']) {
            'icmp' => '/sbin/ping -c 3 -t 10'
                    . (!empty($p['source']) ? ' -S ' . escapeshellarg($p['source']) : '')
                    . (isset($p['size']) ? ' -D -s ' . (int)$p['size'] : '') . ' ' . $dst,
            'tcp' => '/usr/bin/nc -z -w 3' . $src . ' ' . $dst . ' ' . (int)($p['port'] ?? 0),
            'udp' => '/usr/bin/nc -z -u -w 3' . $src . ' ' . $dst . ' ' . (int)($p['port'] ?? 0),
            default => '/usr/sbin/traceroute -w 2 -q 1 -m 20' . $src . ' ' . $dst,
        };
        return $cmd . '; echo "OPNMGR_VPN_PROBE_EXIT=$?"';
    }
}

final class OpnmgrOpnsenseAdapter extends OpnmgrBaseAdapter {
    public function family(): string { return 'opnsense'; }
    public function label(?string $edition = null): string { return 'OPNsense'; }
    public function configRoot(): ?string { return 'opnsense'; }
    public function configPath(): ?string { return '/conf/config.xml'; }
    public function agentFlavor(): ?string { return 'opnsense-plugin'; }

    public function serviceAllowlist(): array {
        return [
            'unbound', 'dnsmasq', 'dhcpd', 'kea-dhcp4', 'kea-dhcp6',
            'openvpn', 'ipsec', 'strongswan', 'wireguard', 'frr',
            'nginx', 'lighttpd', 'openssh', 'sshd', 'ntpd', 'chronyd',
            'syslog-ng', 'cron', 'configd', 'suricata', 'zabbix-agent',
            'haproxy', 'squid', 'radvd', 'miniupnpd', 'telegraf',
            'monit', 'netdata', 'collectd', 'apcupsd', 'pf', 'filter',
        ];
    }

    public function buildAction(string $action, array $p): ?string {
        $common = $this->commonAction($action, $p);
        if ($common !== null) {
            return $common;
        }
        // The OPNsense builds are the long-standing catalogue entries in
        // inc/agent_commands.php; returning null here would hide them.
        $catalog = agent_command_catalog();
        if (!isset($catalog[$action])) {
            return null;
        }
        return ($catalog[$action]['build'])($p);
    }

    public function capabilityImplementation(string $capability, array $firewall): array {
        return match ($capability) {
            'firmware.install' => ['implemented' => true, 'reason' => 'opnsense-update -bkp'],
            'config.restore'   => ['implemented' => true, 'reason' => 'OPNsense\\Core\\Config::restoreBackup() then rc.reload_all'],
            'policy.apply'     => ['implemented' => true, 'reason' => 'Full-config install through Config::restoreBackup() with a local recovery timer',
                                   'requires_probe' => 'opnsense_config_api'],
            'remote.tunnel'    => ['implemented' => true, 'reason' => 'On-demand reverse SSH tunnel'],
            'firewall.emergency_block' => ['implemented' => true,
                                   'reason' => 'pfctl on the OPNMGR_EMERGENCY external alias table, entries kept in /var/db/opnmgr with on-device expiry'],
            default            => ['implemented' => true, 'reason' => ''],
        };
    }

    public function foreignTools(): array {
        return ['pfSsh.php', 'pfSense-upgrade', '/etc/inc/globals.inc', 'opnmgr_agent.sh', '/cf/conf/'];
    }

    public function installConfigShell(string $tmpVar, string $reason, string $reload = 'full'): ?string {
        // Config::restoreBackup() takes the config lock, validates the file
        // and falls back to the previous config if loading it fails. It is
        // what OPNsense's own backup restore uses; there is no configd action
        // for it (`configctl firmware restore` does not exist in core, which
        // is why the pre-3.79 restore command could never have worked).
        $php = 'require_once "script/load_phalcon.php";'
             . '$f = getenv("OPNMGR_CFG");'
             . '$ok = OPNsense\\Core\\Config::getInstance()->restoreBackup($f);'
             . 'echo $ok ? "OPNMGR_INSTALL=ok\\n" : "OPNMGR_INSTALL=rejected\\n";'
             . 'exit($ok ? 0 : 3);';
        $after = opnmgr_detached_shell($reload === 'filter'
            ? "/bin/sh -c '/usr/local/sbin/configctl filter refresh_aliases; /usr/local/sbin/configctl filter reload; /usr/local/sbin/configctl cron restart'"
            : '/usr/local/etc/rc.reload_all');
        return 'cd /usr/local/opnsense/mvc || exit 4' . "\n"
             . 'OPNMGR_CFG="$' . $tmpVar . '" /usr/local/bin/php -r ' . escapeshellarg($php) . ' || exit $?' . "\n"
             . $after . "\n";
    }
}

final class OpnmgrPfsenseAdapter extends OpnmgrBaseAdapter {
    public function family(): string { return 'pfsense'; }
    public function label(?string $edition = null): string {
        return match ($edition) {
            'plus'      => 'pfSense Plus',
            'community' => 'pfSense CE',
            default     => 'pfSense',
        };
    }
    public function configRoot(): ?string { return 'pfsense'; }
    public function configPath(): ?string { return '/cf/conf/config.xml'; }
    public function agentFlavor(): ?string { return 'pfsense-agent'; }

    /** Service names as pfSense's service-utils.inc knows them. */
    public function serviceAllowlist(): array {
        return [
            'unbound', 'dnsmasq', 'dhcpd', 'kea-dhcp4', 'kea-dhcp6', 'dhcrelay',
            'ipsec', 'wireguard', 'ntpd', 'sshd', 'syslogd', 'dpinger',
            'radvd', 'miniupnpd', 'haproxy', 'squid', 'frr', 'bsnmpd',
        ];
    }

    private const SVC = '/usr/local/sbin/pfSsh.php playback svc ';

    public function buildAction(string $action, array $p): ?string {
        $common = $this->commonAction($action, $p);
        if ($common !== null) {
            return $common;
        }
        return match ($action) {
            'service_status'  => self::SVC . 'status '  . escapeshellarg($p['service']),
            'service_restart' => self::SVC . 'restart ' . escapeshellarg($p['service']),
            'service_start'   => self::SVC . 'start '   . escapeshellarg($p['service']),
            'service_stop'    => self::SVC . 'stop '    . escapeshellarg($p['service']),
            'gateway_status'  => '/usr/local/sbin/pfSsh.php playback gatewaystatus',
            'check_updates'   => self::pfsenseCheckUpdates(),
            'install_updates' => self::pfsenseInstallUpdates(),
            'vpn_status'      => match ($p['vpn_type']) {
                'wireguard' => '/usr/local/bin/wg show all',
                'ipsec'     => '/usr/local/sbin/swanctl --list-sas',
                // pfSense has no configctl; each OpenVPN instance exposes a
                // management socket under /var/etc/openvpn/<instance>/sock.
                'openvpn'   => 'for s in /var/etc/openvpn/*/sock; do [ -S "$s" ] || continue; '
                             . 'echo "== $s"; printf "status 3\nquit\n" | /usr/bin/nc -U -w 3 "$s"; done',
            },
            'vpn_restart' => match ($p['vpn_type']) {
                'wireguard' => self::SVC . 'restart wireguard',
                'ipsec'     => self::SVC . 'restart ipsec',
                default     => null,
            },
            'retrieve_config' => '/bin/cat /cf/conf/config.xml | /usr/bin/head -c 1',
            'ssh_key_deploy'  => self::pfsenseAuthorizedKeyCommand((string)($p['public_key'] ?? '')),
            'ssh_host_keys'   => 'for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && ssh-keygen -lf "$f"; done',
            'agent_status'    => '/usr/local/etc/rc.d/opnmgr_agent.sh status 2>&1 || pgrep -lf opnmgr_agent',
            'agent_restart'   => '/usr/local/etc/rc.d/opnmgr_agent.sh restart',
            'agent_install_verify' =>
                'printf \'OPNMGR_INSTALL_PROBE_V1\\n\'; '
              . 'for f in /usr/local/etc/rc.d/opnmgr_agent.sh /usr/local/opnmgr/opnmgr_agent.sh '
              . '/usr/local/opnmgr/opnmgr_collect.php; do '
              . 'if [ -f "$f" ]; then printf \'%s=present\\n\' "$f"; '
              . 'else printf \'%s=MISSING\\n\' "$f"; fi; done',
            default => null,
        };
    }

    /**
     * Install the manager's public key for root on pfSense (3.139.0). pfSense keeps users' authorized keys in config.xml
     * (base64, one key per line); the uid 0 user ("admin") is root, and local_user_set() writes its keys to
     * /root/.ssh/authorized_keys (found on the first real pfSense: there is no user named root), so a key appended to the
     * file alone is lost at the next user sync or reboot. Idempotent: the key is added once and written through
     * write_config() (which keeps pfSense's own config history). null for anything that is not one public key line.
     */
    public static function pfsenseAuthorizedKeyCommand(string $publicKey): ?string {
        require_once __DIR__ . '/../ssh_authorized_key.php';
        $publicKey = trim($publicKey);
        if (!opnmgr_valid_public_key($publicKey)) {
            return null;
        }
        $php = 'require_once("config.inc"); require_once("auth.inc"); $k = trim($argv[1]); $ok = false;'
             . ' foreach (config_get_path("system/user", []) as $i => $u) { if ((string)($u["uid"] ?? "") !== "0") { continue; }'
             . ' $cur = trim((string)base64_decode((string)($u["authorizedkeys"] ?? ""))); $lines = $cur === "" ? [] : preg_split("/\\r?\\n/", $cur);'
             . ' if (!in_array($k, $lines, true)) { $lines[] = $k; config_set_path("system/user/{$i}/authorizedkeys", base64_encode(implode("\\n", $lines)));'
             . ' write_config("OPNManager: manager SSH public key for root"); }'
             . ' local_user_set(config_get_path("system/user/{$i}")); $ok = true; }'
             . ' echo $ok ? "SSH_KEY_DEPLOYED\\n" : "ERROR: no uid 0 (admin/root) user in config.xml\\n";';
        return '/usr/local/bin/php -r ' . escapeshellarg($php) . ' ' . escapeshellarg($publicKey);
    }

    /**
     * Check for a firmware update now (3.140.0). pfSense-upgrade -c exits 0 even when it cannot reach the repository
     * (seen on the lab VM without WAN), so the outcome is read from its words, as the collector does. A conclusive answer
     * replaces the collector's cached check (state dir /var/db/opnmgr), so the next check-in reports it instead of a
     * result up to six hours old.
     */
    public static function pfsenseCheckUpdates(): string {
        return 'F=/var/db/opnmgr/firmware_check.txt; mkdir -p /var/db/opnmgr; '
             . '/usr/local/sbin/pfSense-upgrade -c > "$F.tmp" 2>&1; cat "$F.tmp"; '
             . 'if grep -Eq ' . escapeshellarg('is available|up to date') . ' "$F.tmp"; then mv -f "$F.tmp" "$F"; echo "OPNMGR_UPDATE_CHECK=ok"; '
             . 'else rm -f "$F.tmp"; echo "OPNMGR_UPDATE_CHECK=failed"; fi';
    }

    /**
     * Install a firmware update (3.140.0). pfSense-upgrade -y (non-interactive; flags read from pfSense-upgrade -h on CE
     * 2.9.2) upgrades and then reboots, which can take longer than the agent's 300 s command limit and would cut the
     * report short, so: check first (output, not exit code - see pfsenseCheckUpdates), and only when a new version is
     * reported start the upgrade detached and say so. "Up to date" and a failed check are reported with an
     * OPNMGR_UPDATE_EXIT marker; a started upgrade has none (OPNMGR_UPDATE_STARTED), and the version the firewall
     * reports after its reboot is the evidence.
     */
    public static function pfsenseInstallUpdates(): string {
        return 'LOG=/cf/conf/opnmanager_update.log; : >"$LOG" 2>/dev/null; '
             . 'CHK=$(/usr/local/sbin/pfSense-upgrade -c 2>&1); printf \'%s\\n\' "$CHK" >>"$LOG"; '
             . 'case "$CHK" in '
             . '*" is available"*) /usr/sbin/daemon -f /usr/local/sbin/pfSense-upgrade -y -l /cf/conf/upgrade_log.txt; '
             . 'echo "OPNMGR_UPDATE_STARTED" | tee -a "$LOG"; echo "pfSense-upgrade -y started in the background; the firewall reboots when it finishes (log /cf/conf/upgrade_log.txt)";; '
             . '*"up to date"*) echo "OPNMGR_UPDATE_EXIT=0" | tee -a "$LOG"; echo "Nothing to install: pfSense reports it is up to date";; '
             . '*) echo "OPNMGR_UPDATE_EXIT=1" | tee -a "$LOG"; echo "The update check failed, so nothing was installed";; '
             . 'esac; echo "--- pfSense-upgrade -c ---"; printf \'%s\\n\' "$CHK" | tail -n 40';
    }

    public function unsupportedReason(string $action): string {
        return match ($action) {
            'vpn_restart' => 'Restarting OpenVPN on pfSense needs the instance id (svc restart openvpn server <id>); '
                . 'whole-service restart is not offered.',
            default => parent::unsupportedReason($action),
        };
    }

    public function capabilityImplementation(string $capability, array $firewall): array {
        return match ($capability) {
            'firmware.install' => ['implemented' => true,
                                   'reason' => 'pfSense-upgrade -c, then pfSense-upgrade -y detached when a new version is reported (it reboots when done)'],
            'config.restore'   => ['implemented' => true,
                                   'reason' => 'config_restore() from config.lib.inc (takes the config lock, keeps a backup)',
                                   'requires_probe' => 'pfsense_config_restore'],
            'policy.apply'     => ['implemented' => true,
                                   'reason' => 'Full-config install through config_restore() with a local recovery timer',
                                   'requires_probe' => 'pfsense_config_restore'],
            // 3.146.0: an empty host alias is the table; pfSense empties it on every filter reload, so pfSense agent 1.0.7
            // re-applies the unexpired entries (and drops expired ones) at each check-in.
            'firewall.emergency_block' => ['implemented' => true,
                                   'reason' => 'pf table from an empty host alias; entries re-applied by the agent after filter reloads and reboots (pfSense agent 1.0.7)'],
            // 3.139.0: the tunnel needs only SSH from the manager (no pf rule since the syshook was retired) and the manager's
            // key for root, which pfSense keeps in config.xml (system/user[root]/authorizedkeys) and rewrites the file from.
            'remote.tunnel'    => ['implemented' => true,
                                   'reason' => 'On-demand SSH tunnel to the web GUI; the manager key is kept in config.xml for root'],
            'agent.update'     => ['implemented' => true, 'reason' => 'pfSense agent installer re-run'],
            default            => ['implemented' => true, 'reason' => ''],
        };
    }

    public function foreignTools(): array {
        return ['configctl', 'opnsense-update', 'opnsense-version', 'pluginctl',
                '/usr/local/opnsense/', 'os-opnmanager-agent', 'install_opnmanager_agent.sh',
                'rc.d/opnmanager_agent', 'rc.syshook.d'];
    }

    public function installConfigShell(string $tmpVar, string $reason, string $reload = 'full'): ?string {
        // config_restore() (config.lib.inc) backs up the current config, takes
        // the 'config' lock, replaces /cf/conf/config.xml, drops the cache and
        // writes it back through write_config(). Reloading afterwards is the
        // same rc script the GUI's restore uses.
        $php = 'require_once("config.inc"); require_once("config.lib.inc");'
             . 'if (!function_exists("config_restore")) { echo "OPNMGR_INSTALL=unsupported\\n"; exit(5); }'
             . '$ok = config_restore(getenv("OPNMGR_CFG"), ' . var_export(substr($reason, 0, 120), true) . ');'
             . 'echo $ok ? "OPNMGR_INSTALL=ok\\n" : "OPNMGR_INSTALL=rejected\\n";'
             . 'exit($ok ? 0 : 3);';
        $after = opnmgr_detached_shell($reload === 'filter' ? '/etc/rc.filter_configure' : '/etc/rc.reload_all');
        return 'OPNMGR_CFG="$' . $tmpVar . '" /usr/local/bin/php -r ' . escapeshellarg($php) . ' || exit $?' . "\n"
             . $after . "\n";
    }
}

/** Unknown or conflicting evidence: read-only, and only base FreeBSD tools. */
final class OpnmgrUnknownAdapter extends OpnmgrBaseAdapter {
    public function family(): string { return 'unknown'; }
    public function label(?string $edition = null): string { return 'Unknown platform'; }
    public function configRoot(): ?string { return null; }
    public function configPath(): ?string { return null; }
    public function agentFlavor(): ?string { return null; }
    public function serviceAllowlist(): array { return []; }

    public function buildAction(string $action, array $p): ?string {
        // Only the read-only base-system diagnostics. reboot is in
        // commonAction() but is a write and is refused here.
        if (in_array($action, ['ping', 'traceroute', 'dns_lookup', 'interface_list'], true)) {
            return $this->commonAction($action, $p);
        }
        return null;
    }

    public function unsupportedReason(string $action): string {
        return 'The platform of this firewall has not been verified, so it is read-only. '
             . 'It will be unlocked once the agent reports its platform.';
    }

    public function capabilityImplementation(string $capability, array $firewall): array {
        return ['implemented' => false, 'reason' => $this->unsupportedReason($capability)];
    }

    public function foreignTools(): array { return []; }
    public function installConfigShell(string $tmpVar, string $reason, string $reload = 'full'): ?string { return null; }
}
