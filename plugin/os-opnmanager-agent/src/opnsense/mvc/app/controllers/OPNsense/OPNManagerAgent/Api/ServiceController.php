<?php

/**
 *    Copyright (C) 2024 OPNManager
 *    All rights reserved.
 *
 *    Redistribution and use in source and binary forms, with or without
 *    modification, are permitted provided that the following conditions are met:
 *
 *    1. Redistributions of source code must retain the above copyright notice,
 *       this list of conditions and the following disclaimer.
 *
 *    2. Redistributions in binary form must reproduce the above copyright
 *       notice, this list of conditions and the following disclaimer in the
 *       documentation and/or other materials provided with the distribution.
 *
 *    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 *    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 *    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 *    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 *    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *    POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\OPNManagerAgent\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

/**
 * Class ServiceController
 * @package OPNsense\OPNManagerAgent\Api
 */
class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\OPNManagerAgent\OPNManagerAgent';
    protected static $internalServiceTemplate = 'OPNsense/OPNManagerAgent';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'opnmanager_agent';

    /**
     * Get service status
     * @return array
     */
    public function statusAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('opnmanager_agent status');

        $status = 'unknown';
        if (strpos($response, 'is running') !== false) {
            $status = 'running';
        } elseif (strpos($response, 'is not running') !== false) {
            $status = 'stopped';
        }

        return ['status' => $status, 'response' => trim($response)];
    }

    /**
     * Start service
     * @return array
     */
    public function startAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('opnmanager_agent start');
        return ['response' => trim($response)];
    }

    /**
     * Stop service
     * @return array
     */
    public function stopAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('opnmanager_agent stop');
        return ['response' => trim($response)];
    }

    /**
     * Restart service
     * @return array
     */
    public function restartAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('opnmanager_agent restart');
        return ['response' => trim($response)];
    }

    /**
     * Force immediate check-in
     * @return array
     */
    public function checkinAction()
    {
        $backend = new Backend();
        $response = $backend->configdRun('opnmanager_agent checkin');
        return ['response' => trim($response)];
    }

    /**
     * Get or generate hardware ID
     * @return array
     */
    public function gethardwareidAction()
    {
        $hwIdFile = '/usr/local/etc/opnmanager_hardware_id';
        $hardwareId = '';

        // Check if hardware ID file exists
        if (file_exists($hwIdFile)) {
            $hardwareId = trim(file_get_contents($hwIdFile));
        }

        // If not, generate one
        if (empty($hardwareId)) {
            // Try to get from hostid
            if (file_exists('/etc/hostid')) {
                $hwId = trim(file_get_contents('/etc/hostid'));
            }

            // Fallback: smbios UUID
            if (empty($hwId) || $hwId === '00000000') {
                $hwId = trim(shell_exec('kenv -q smbios.system.uuid 2>/dev/null') ?? '');
            }

            // Fallback: MAC address
            if (empty($hwId) || $hwId === 'Not Settable' || $hwId === 'Not Present') {
                $hwId = trim(shell_exec("ifconfig | grep -o 'ether [0-9a-f:]*' | head -1 | awk '{print \$2}' | tr -d ':'") ?? '');
            }

            // Last resort: random
            if (empty($hwId)) {
                $hwId = bin2hex(random_bytes(16));
            }

            // Create MD5 hash
            $hardwareId = substr(md5($hwId), 0, 32);

            // Save to file
            file_put_contents($hwIdFile, $hardwareId);
            chmod($hwIdFile, 0600);
        }

        return ['hardware_id' => $hardwareId];
    }

    /**
     * Get plugin version info
     * @return array
     */
    public function versionAction()
    {
        return [
            'plugin_version' => '1.2.7',
            'plugin_name' => 'OPNManager Agent',
            'release_date' => '2025-12-06'
        ];
    }

    /**
     * Private directory for the uninstall script and its log (agent 1.9.8).
     *
     * The script used to be written to /tmp/opnmanager_uninstall.sh and then run as root, and its log appended to
     * /tmp/opnmanager_uninstall_debug.log: fixed names in a world-writable directory, so any local user could have
     * planted a symlink or a script of their own there first. Everything now lives in the agent's state directory,
     * which only root can enter: it is created 0700 if missing, refused if it is a symlink or not owned by root,
     * and its mode is reset to 0700.
     *
     * @return string|null the directory, or null when it cannot be trusted
     */
    public static function privateWorkDir(string $dir = '/var/db/opnmanager_agent'): ?string
    {
        if (!is_dir($dir) && !is_link($dir)) {
            $old = umask(0077);
            @mkdir($dir, 0700, true);
            umask($old);
        }
        clearstatcache(true, $dir);
        $st = @lstat($dir);
        if ($st === false || is_link($dir) || ($st['mode'] & 0170000) !== 0040000) {
            return null;
        }
        if (function_exists('posix_geteuid') && $st['uid'] !== posix_geteuid()) {
            return null;
        }
        if (($st['mode'] & 0777) !== 0700 && !@chmod($dir, 0700)) {
            return null;
        }
        return $dir;
    }

    /**
     * Write $body to a new, unpredictably named, owner-only file in $dir (exclusive create: an existing file or a
     * symlink is never written through). Returns its path, or null.
     */
    public static function writePrivateScript(string $dir, string $body): ?string
    {
        for ($i = 0; $i < 5; $i++) {
            $path = $dir . '/uninstall.' . bin2hex(random_bytes(8)) . '.sh';
            $old = umask(0077);
            $fh = @fopen($path, 'x');
            umask($old);
            if ($fh === false) {
                continue;
            }
            $ok = fwrite($fh, $body) === strlen($body);
            fclose($fh);
            if (!$ok || !@chmod($path, 0700)) {
                @unlink($path);
                return null;
            }
            return $path;
        }
        return null;
    }

    /**
     * Uninstall the plugin
     * @return array
     */
    public function uninstallAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'error', 'message' => 'POST required'];
        }

        $workDir = self::privateWorkDir();
        if ($workDir === null) {
            return ['status' => 'error', 'message' => 'Uninstall not started: /var/db/opnmanager_agent is not a root-only directory.'];
        }
        $logFile = $workDir . '/uninstall.log';

        // Stop service first
        $backend = new Backend();
        $backend->configdRun('opnmanager_agent stop');

        // Remove configuration from config.xml using OPNsense API
        file_put_contents($logFile, date('Y-m-d H:i:s') . " Starting uninstall config removal\n", FILE_APPEND);

        try {
            $config = \OPNsense\Core\Config::getInstance();
            $configObj = $config->object();

            file_put_contents($logFile, date('Y-m-d H:i:s') . " Got config object\n", FILE_APPEND);

            // Check for both possible paths
            $removed = false;
            if (isset($configObj->OPNsense->opnmanageragent)) {
                file_put_contents($logFile, date('Y-m-d H:i:s') . " Found opnmanageragent (lowercase)\n", FILE_APPEND);
                unset($configObj->OPNsense->opnmanageragent);
                $removed = true;
            }
            if (isset($configObj->OPNsense->OPNManagerAgent)) {
                file_put_contents($logFile, date('Y-m-d H:i:s') . " Found OPNManagerAgent (camelcase)\n", FILE_APPEND);
                unset($configObj->OPNsense->OPNManagerAgent);
                $removed = true;
            }

            if ($removed) {
                file_put_contents($logFile, date('Y-m-d H:i:s') . " Saving config...\n", FILE_APPEND);
                $config->save();
                file_put_contents($logFile, date('Y-m-d H:i:s') . " Config saved successfully\n", FILE_APPEND);
            } else {
                file_put_contents($logFile, date('Y-m-d H:i:s') . " No config found to remove\n", FILE_APPEND);
            }
        } catch (\Exception $e) {
            file_put_contents($logFile, date('Y-m-d H:i:s') . " ERROR: " . $e->getMessage() . "\n", FILE_APPEND);
            error_log("Config removal error: " . $e->getMessage());
        }

        // Create uninstall script - runs after response is sent. Its log is the private one above ($LOG), and it
        // removes itself ("$0") when done.
        $script = <<<'BASH'
#!/bin/sh
# OPNManager Agent Uninstall Script
LOG=/var/db/opnmanager_agent/uninstall.log
sleep 2

# Stop agent
pkill -f opnmanager_agent 2>/dev/null
service opnmanager_agent stop 2>/dev/null
sysrc -x opnmanager_agent_enable 2>/dev/null

# Remove ALL plugin files
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/OPNManagerAgent
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/OPNManagerAgent
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/OPNManagerAgent
rm -rf /usr/local/opnsense/scripts/OPNsense/OPNManagerAgent
rm -rf /usr/local/opnsense/service/templates/OPNsense/OPNManagerAgent
rm -f /usr/local/opnsense/service/conf/actions.d/actions_opnmanager_agent.conf
rm -f /usr/local/etc/inc/plugins.inc.d/opnmanageragent.inc
rm -f /usr/local/etc/rc.d/opnmanager_agent
rm -f /var/run/opnmanager_agent.pid
rm -f /var/log/opnmanager_agent.log*
rm -f /usr/local/etc/opnmanager_hardware_id

# Remove SSH key from authorized_keys if it exists (look for opnmanager comment)
if [ -f /root/.ssh/authorized_keys ]; then
    grep -v "opnmanager\|OPNManager" /root/.ssh/authorized_keys > /root/.ssh/authorized_keys.tmp 2>/dev/null
    mv /root/.ssh/authorized_keys.tmp /root/.ssh/authorized_keys 2>/dev/null
    chmod 600 /root/.ssh/authorized_keys 2>/dev/null
fi

# Backup and remove config from config.xml (double-check in case API method failed)
echo "$(date '+%Y-%m-%d %H:%M:%S') Backing up config.xml" >> "$LOG"
cp /conf/config.xml /conf/config.xml.pre_opnmanager_uninstall 2>/dev/null

echo "$(date '+%Y-%m-%d %H:%M:%S') Checking for opnmanageragent config in XML" >> "$LOG"
if grep -q '<opnmanageragent>' /conf/config.xml; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') Found opnmanageragent config, removing..." >> "$LOG"

    # Use xml-starlet if available (best method)
    if command -v xml >/dev/null 2>&1; then
        echo "$(date '+%Y-%m-%d %H:%M:%S') Using xml-starlet" >> "$LOG"
        xml ed -d '//OPNsense/opnmanageragent' /conf/config.xml > /conf/config.xml.tmp 2>>"$LOG"
        if [ $? -eq 0 ]; then
            mv /conf/config.xml.tmp /conf/config.xml
            echo "$(date '+%Y-%m-%d %H:%M:%S') XML removed with xml-starlet" >> "$LOG"
        fi
    else
        # Fallback to sed
        echo "$(date '+%Y-%m-%d %H:%M:%S') Using sed" >> "$LOG"
        sed -i.bak '/<opnmanageragent>/,/<\/opnmanageragent>/d' /conf/config.xml 2>>"$LOG"
        echo "$(date '+%Y-%m-%d %H:%M:%S') XML removed with sed" >> "$LOG"
    fi

    # Verify removal
    if grep -q '<opnmanageragent>' /conf/config.xml; then
        echo "$(date '+%Y-%m-%d %H:%M:%S') WARNING: Config still exists after removal!" >> "$LOG"
    else
        echo "$(date '+%Y-%m-%d %H:%M:%S') Config successfully removed" >> "$LOG"
    fi
else
    echo "$(date '+%Y-%m-%d %H:%M:%S') No opnmanageragent config found in XML" >> "$LOG"
fi

# Clear OPNsense menu cache
echo "$(date '+%Y-%m-%d %H:%M:%S') Clearing menu cache" >> "$LOG"
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml
rm -rf /var/lib/php/cache/*

# Restart configd to reload actions
echo "$(date '+%Y-%m-%d %H:%M:%S') Restarting configd" >> "$LOG"
service configd restart

# DO NOT restart web GUI - user is still logged in!
# Menu will update after user logs out/in

echo "$(date '+%Y-%m-%d %H:%M:%S') Uninstall complete" >> "$LOG"
rm -f "$0"
exit 0
BASH;

        // Write the script to a new private file and run it in the background with /bin/sh (no reliance on the
        // file's execute bit, no path another user can influence).
        $scriptFile = self::writePrivateScript($workDir, $script);
        if ($scriptFile === null) {
            return ['status' => 'error', 'message' => 'Uninstall not started: the uninstall script could not be written to ' . $workDir . '.'];
        }
        exec('nohup /bin/sh ' . escapeshellarg($scriptFile) . ' >> ' . escapeshellarg($logFile) . ' 2>&1 &');

        return [
            'status' => 'success',
            'message' => 'Uninstall started. Check ' . $logFile . ' for details. Log out/in to finish.'
        ];
    }
}
