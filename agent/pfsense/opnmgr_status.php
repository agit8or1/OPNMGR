<?php
/*
 * OPNManager pfSense agent (1.0.5): the agent's status for the dashboard widget and Status > OPNManager Agent.
 * Installed as /usr/local/opnmgr/opnmgr_status.php. Read-only: it reads the agent's own files and never changes
 * anything, config.xml included. Values are returned raw; the pages escape everything they print.
 */

if (!function_exists('opnmgr_agent_status')) {
    /** @return array<string, mixed> */
    function opnmgr_agent_status(int $logLines = 0): array
    {
        $root = getenv('OPNMGR_STATUS_ROOT') ?: '';   // tests only: a directory standing in for /
        $f = fn(string $p) => $root . $p;
        $s = [
            'installed' => is_file($f('/usr/local/opnmgr/opnmgr_agent.sh')),
            'version' => '', 'running' => false, 'pid' => 0,
            'server' => '', 'verify_ssl' => true, 'enrolled' => false, 'enroll_pending' => false, 'hardware_id' => '',
            'last_attempt' => 0, 'last_success' => 0, 'last_error' => 0, 'last_error_message' => '',
            'consecutive_failures' => 0, 'interval' => 120, 'log' => [], 'now' => time(),
        ];
        $agent = (string)@file_get_contents($f('/usr/local/opnmgr/opnmgr_agent.sh'), false, null, 0, 4096);
        if (preg_match('/^AGENT_VERSION="(\d+\.\d+\.\d+)"/m', $agent, $m)) {
            $s['version'] = $m[1];
        }
        $pid = (int)trim((string)@file_get_contents($f('/var/run/opnmgr_agent.pid')));
        $s['running'] = $pid > 0 && function_exists('posix_kill') && posix_kill($pid, 0);   // the daemon(8) supervisor
        $s['pid'] = $s['running'] ? (int)trim((string)@file_get_contents($f('/var/run/opnmgr_agent.child.pid'))) : 0;

        // The configuration is shell KEY=value written by the installer; parsed for three keys, never sourced.
        foreach (@file($f('/usr/local/etc/opnmgr_agent.conf'), FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            if (preg_match('/^SERVER_URL="?(https?:\/\/[^"\s]+)"?$/', $line, $m)) {
                $s['server'] = $m[1];
            } elseif (preg_match('/^VERIFY_SSL=(\d)$/', $line, $m)) {
                $s['verify_ssl'] = $m[1] === '1';
            } elseif (preg_match('/^ENROLL_TOKEN=/', $line)) {
                $s['enroll_pending'] = true;
            }
        }
        $s['enrolled'] = @filesize($f('/usr/local/etc/opnmanager_api_key')) > 0;
        $hid = trim((string)@file_get_contents($f('/usr/local/etc/opnmanager_hardware_id')));
        $s['hardware_id'] = preg_match('/^[0-9a-f]{32}$/', $hid) ? $hid : '';

        foreach (@file($f('/var/db/opnmgr_agent/status'), FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            [$k, $v] = array_pad(explode('=', $line, 2), 2, '');
            if (in_array($k, ['last_attempt', 'last_success', 'last_error', 'consecutive_failures', 'interval'], true) && ctype_digit($v)) {
                $s[$k] = (int)$v;
            } elseif ($k === 'last_error_message') {
                $s[$k] = substr($v, 0, 200);
            }
        }
        if ($logLines > 0) {
            $s['log'] = opnmgr_agent_log_tail($f('/var/log/opnmgr_agent.log'), $logLines);
        }
        return $s;
    }

    /** The last $n lines of the agent log, reading at most 64 KiB from its end. */
    function opnmgr_agent_log_tail(string $file, int $n): array
    {
        $size = (int)@filesize($file);
        $fh = $size > 0 ? @fopen($file, 'rb') : false;
        if (!$fh) {
            return [];
        }
        $len = min($size, 65536);
        fseek($fh, -$len, SEEK_END);
        $data = (string)fread($fh, $len);
        fclose($fh);
        $lines = explode("\n", rtrim($data, "\n"));
        if ($len < $size) {
            array_shift($lines);   // a partial first line
        }
        return array_slice($lines, -$n);
    }

    /**
     * The overall state: [level, text]. level is success (checked in within three intervals), warning (late, or
     * waiting for enrolment) or danger (not running, not configured, or failing).
     */
    function opnmgr_agent_health(array $s): array
    {
        if (!$s['installed']) {
            return ['danger', 'The agent is not installed'];
        }
        if (!$s['running']) {
            return ['danger', 'The agent is not running'];
        }
        if ($s['server'] === '') {
            return ['danger', 'No manager configured (SERVER_URL)'];
        }
        if ($s['consecutive_failures'] > 0) {
            return ['danger', sprintf('Check-ins are failing (%d in a row)', $s['consecutive_failures'])];
        }
        if (!$s['enrolled'] && $s['enroll_pending']) {
            return ['warning', 'Waiting for enrolment'];
        }
        if ($s['last_success'] === 0) {
            return ['warning', 'No check-in recorded yet'];
        }
        $age = $s['now'] - $s['last_success'];
        if ($age > 3 * max(60, $s['interval']) + 60) {
            return ['warning', 'Last check-in ' . opnmgr_agent_ago($age) . ' ago'];
        }
        return ['success', 'Connected'];
    }

    function opnmgr_agent_ago(int $seconds): string
    {
        $seconds = max(0, $seconds);
        if ($seconds < 120) {
            return $seconds . ' s';
        }
        if ($seconds < 7200) {
            return intdiv($seconds, 60) . ' min';
        }
        if ($seconds < 172800) {
            return intdiv($seconds, 3600) . ' h';
        }
        return intdiv($seconds, 86400) . ' days';
    }

    /** "2026-12-22 21:57:28 (3 min ago)", or "never". */
    function opnmgr_agent_when(int $t, int $now): string
    {
        return $t > 0 ? date('Y-m-d H:i:s', $t) . ' (' . opnmgr_agent_ago($now - $t) . ' ago)' : 'never';
    }
}
