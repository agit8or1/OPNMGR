#!/bin/sh

# OPNManager Agent Plugin Uninstaller
# Removes the OPNManager agent plugin from OPNsense

echo "=========================================="
echo "OPNManager Agent Plugin Uninstaller"
echo "=========================================="
echo ""

# Check if running as root
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root"
    exit 1
fi

# Confirm uninstall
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
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/OPNManagerAgent
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/OPNManagerAgent

# Remove scripts
rm -rf /usr/local/opnsense/scripts/OPNsense/OPNManagerAgent

# Remove service templates
rm -rf /usr/local/opnsense/service/templates/OPNsense/OPNManagerAgent

# Remove service config
rm -f /usr/local/opnsense/service/conf/actions.d/actions_opnmanager_agent.conf

# Remove plugin include
rm -f /usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc

# Remove rc.d script
rm -f /usr/local/etc/rc.d/opnmanager_agent

# Remove PID file
rm -f /var/run/opnmanager_agent.pid
rm -f /var/run/opnmanager_agent.supervisor.pid

# Remove log files
rm -f /var/log/opnmanager_agent.log
rm -f /var/log/opnmanager_agent.log.old

# Remove hardware ID file
rm -f /usr/local/etc/opnmanager_hardware_id

# Backup and remove config from config.xml
echo "Removing config from config.xml..."
cp /conf/config.xml /conf/config.xml.before_opnmanager_removal 2>/dev/null
sed -i '' '/<opnmanageragent>/,/<\/opnmanageragent>/d' /conf/config.xml 2>/dev/null || true

echo ""
echo "Flushing ALL caches..."

# AGGRESSIVE cache clearing - critical for menu removal
rm -rf /tmp/Phalcon* 2>/dev/null
rm -rf /tmp/opnsense_* 2>/dev/null
rm -rf /var/cache/phalcon/* 2>/dev/null
rm -rf /usr/local/opnsense/mvc/app/cache/* 2>/dev/null
rm -f /tmp/*.cache 2>/dev/null
rm -f /var/run/*.cache 2>/dev/null

# Clear PHP opcache if enabled
php -r 'if(function_exists("opcache_reset")){opcache_reset();}' 2>/dev/null

echo "Restarting configd..."
service configd start
sleep 3

# Force config reload
echo "Reloading plugin configuration..."
/usr/local/etc/rc.configure_plugins 2>/dev/null
configctl template reload OPNsense/Menu 2>/dev/null
configctl service reload all 2>/dev/null

# Restart web GUI
echo "Restarting web GUI..."
/usr/local/etc/rc.restart_webgui >/dev/null 2>&1

echo ""
echo "=========================================="
echo "Uninstall complete!"
echo "=========================================="
echo ""
echo "The OPNManager Agent has been removed."
echo "Clear your browser cache or log out/in to see changes."
echo ""

exit 0
