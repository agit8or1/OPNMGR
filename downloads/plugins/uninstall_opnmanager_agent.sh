#!/bin/sh

# OPNManager Agent Plugin Uninstaller
# Removes the OPNManager agent plugin from OPNsense.
#
#   fetch -o /tmp/uninstall_opnmanager_agent.sh https://<manager>/downloads/plugins/uninstall_opnmanager_agent.sh
#   sh /tmp/uninstall_opnmanager_agent.sh            # asks for confirmation
#
# or non-interactively (also when piped: fetch -o - ... | sh -s -- --yes):
#
#   sh /tmp/uninstall_opnmanager_agent.sh --yes
#
# Removes the plugin files, the rc.d script and rc.conf entry, the watchdog cron
# entry, the agent's identity, credentials, pinned release key, state, the
# speed-test binary it downloaded and its logs, and the plugin's own
# <opnmanageragent> section of config.xml (backed up first to
# /conf/config.xml.before_opnmanager_removal). It does not remove the manager's
# SSH key from /root/.ssh/authorized_keys, which enrolment may have added; it
# prints the line to remove by hand if you want that access gone too.
#
# OPNMGR_PREFIX is for the test suite only: it roots every path under a scratch
# directory. Leave it unset on a firewall.

P="${OPNMGR_PREFIX:-}"
ASSUME_YES=0
for a in "$@"; do
    case "$a" in
        --yes|-y) ASSUME_YES=1 ;;
        *) echo "ERROR: unknown option $a (use --yes to skip the confirmation)"; exit 2 ;;
    esac
done

echo "=========================================="
echo "OPNManager Agent Plugin Uninstaller"
echo "=========================================="
echo ""

# Check if running as root
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root"
    exit 1
fi

# OPNsense only: on pfSense the pfSense agent's own installer uninstalls it
# (install_opnmgr_agent_pfsense.sh --uninstall).
if [ ! -x "$P/usr/local/sbin/opnsense-version" ] && [ ! -d "$P/usr/local/opnsense" ]; then
    echo "ERROR: This is not OPNsense. On pfSense run the pfSense installer with --uninstall."
    exit 1
fi

if [ "$ASSUME_YES" != "1" ]; then
    if [ ! -t 0 ]; then
        echo "ERROR: Not a terminal, so there is no one to confirm. Re-run with --yes."
        exit 1
    fi
    echo "This will completely remove the OPNManager Agent plugin."
    echo ""
    printf "Are you sure you want to continue? [y/N]: "
    read -r response
    case "$response" in
        [yY][eE][sS]|[yY])
            ;;
        *)
            echo "Uninstall cancelled."
            exit 0
            ;;
    esac
fi

echo ""
echo "Stopping service..."
service opnmanager_agent stop 2>/dev/null || true

# Unschedule the watchdog before removing its script, or cron keeps trying to
# restart a service whose files are about to be deleted.
echo "Unscheduling agent watchdog..."
crontab -l 2>/dev/null | grep -v "OPNManagerAgent/watchdog.sh" | crontab - 2>/dev/null || true
pkill -f opnmanager_agent 2>/dev/null || true

echo "Removing service from rc.conf..."
sysrc -x opnmanager_agent_enable 2>/dev/null || true

echo "Stopping configd before removing files..."
service configd stop >/dev/null 2>&1
sleep 1

echo "Removing plugin files..."

# Remove MVC components
rm -rf "$P/usr/local/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent"
rm -rf "$P/usr/local/opnsense/mvc/app/models/OPNsense/OPNManagerAgent"
rm -rf "$P/usr/local/opnsense/mvc/app/views/OPNsense/OPNManagerAgent"

# Remove scripts
rm -rf "$P/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent"

# Remove service templates
rm -rf "$P/usr/local/opnsense/service/templates/OPNsense/OPNManagerAgent"

# Remove service config
rm -f "$P/usr/local/opnsense/service/conf/actions.d/actions_opnmanager_agent.conf"

# Remove plugin include
rm -f "$P/usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc"

# Remove rc.d script
rm -f "$P/usr/local/etc/rc.d/opnmanager_agent"

# Remove PID files
rm -f "$P/var/run/opnmanager_agent.pid"
rm -f "$P/var/run/opnmanager_agent.supervisor.pid"

# Remove log files
rm -f "$P/var/log/opnmanager_agent.log"
rm -f "$P/var/log/opnmanager_agent.log.old"
rm -f "$P/var/log/opnmanager_agent_update.log"
rm -f "$P/var/log/opnmanager_enrollment.log"

# Identity, credentials, the pinned release key, enrolment proof and state
rm -f "$P/usr/local/etc/opnmanager_hardware_id"
rm -f "$P/usr/local/etc/opnmanager_api_key"
rm -f "$P/usr/local/etc/opnmanager_api_secret"
rm -f "$P/usr/local/etc/opnmanager_release_pubkey"
rm -rf "$P/var/db/opnmanager_agent"

# The Ookla speed-test binary the agent downloads on demand, and its state
rm -rf "$P/usr/local/opnmgr/bin" "$P/var/db/opnmgr-ookla"
rmdir "$P/usr/local/opnmgr" 2>/dev/null || true

# Backup and remove config from config.xml
echo "Removing config from config.xml..."
cp "$P/conf/config.xml" "$P/conf/config.xml.before_opnmanager_removal" 2>/dev/null
sed -i '' '/<opnmanageragent>/,/<\/opnmanageragent>/d' "$P/conf/config.xml" 2>/dev/null || true

echo ""
echo "Flushing ALL caches..."

# AGGRESSIVE cache clearing - critical for menu removal
if [ -z "$P" ]; then
    rm -rf /tmp/Phalcon* 2>/dev/null
    rm -rf /tmp/opnsense_* 2>/dev/null
    rm -f /tmp/*.cache 2>/dev/null
    rm -f /var/run/*.cache 2>/dev/null
fi
rm -rf "$P/var/cache/phalcon/"* 2>/dev/null
rm -rf "$P/usr/local/opnsense/mvc/app/cache/"* 2>/dev/null

# Clear PHP opcache if enabled
php -r 'if(function_exists("opcache_reset")){opcache_reset();}' 2>/dev/null

echo "Restarting configd..."
service configd start
sleep 3

# Force config reload
echo "Reloading plugin configuration..."
"$P/usr/local/etc/rc.configure_plugins" 2>/dev/null
configctl template reload OPNsense/Menu 2>/dev/null
configctl service reload all 2>/dev/null

# Restart web GUI
echo "Restarting web GUI..."
"$P/usr/local/etc/rc.restart_webgui" >/dev/null 2>&1

echo ""
echo "=========================================="
echo "Uninstall complete!"
echo "=========================================="
echo ""
echo "The OPNManager Agent has been removed."
echo "Clear your browser cache or log out/in to see changes."
if grep -qi "opnmanager\|opnmgr" "$P/root/.ssh/authorized_keys" 2>/dev/null; then
    echo ""
    echo "Note: /root/.ssh/authorized_keys still holds the manager's SSH key (added at enrolment)."
    echo "      Remove that line by hand if the manager should no longer reach this firewall."
fi
echo "Delete or archive the firewall in OPNManager."
echo ""

exit 0
