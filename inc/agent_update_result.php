<?php
/**
 * OPNMGR agent update outcome (GitHub issue #77).
 *
 * An agent update command (firewall_commands.action = 'agent_update', queued by api/trigger_agent_update.php or a
 * bulk operation) was recorded as `completed` even when it printed "UPDATE FAILED": the agent reports every command
 * that does not time out as completed (its shell pipeline loses the exit status), and nothing on the manager read the
 * output. The reboot/agent-restart sweep then also settled unanswered update commands as completed.
 *
 * The outcome is now decided here, from what the update actually did:
 *
 *   1. The command's output ends with a marker line from inc/agent_update.php's script or the agent's update_apply.sh:
 *        OPNMGR_AGENT_UPDATE: FAILED      ... -> failed
 *        OPNMGR_AGENT_UPDATE: STAGED      ... -> installed and verified on disk; the command stays `sent`
 *      Anything else (no marker, a reported failure or timeout) -> failed. Nothing in the output alone makes an agent
 *      update `completed`.
 *   2. The detached finaliser on the firewall restarts the agent and commits only once the new agent is running, or
 *      restores the previous files. Agent 1.9.7+ reports that result at every check-in (agent_update_result:
 *      "result=committed|rolled_back|abandoned id=<update id> ..."). agent_update_settle() completes the command only on
 *      `committed` for this command's update id while the agent reports the target version, fails it on a rollback,
 *      and fails it when AGENT_UPDATE_CONFIRM_MINUTES pass without that confirmation.
 *
 * @since agent 1.9.7 (GitHub issue #77)
 */

require_once __DIR__ . '/audit.php';

if (!defined('AGENT_UPDATE_CONFIRM_MINUTES')) {
    /** How long after delivery an agent update may stay unconfirmed before it is recorded as failed. */
    define('AGENT_UPDATE_CONFIRM_MINUTES', 20);
}

if (!function_exists('agent_update_parse_marker')) {
    /**
     * The last OPNMGR_AGENT_UPDATE marker in a command's output.
     *
     * @return array{state:string, fields:array<string,string>}|null
     */
    function agent_update_parse_marker(string $output): ?array {
        if (!preg_match_all('/^OPNMGR_AGENT_UPDATE: (STAGED|FAILED|COMMITTED|ROLLED_BACK)\b(.*)$/m', $output, $m, PREG_SET_ORDER)) {
            return null;
        }
        $last = end($m);
        return ['state' => $last[1], 'fields' => agent_update_parse_fields($last[2])];
    }
}

if (!function_exists('agent_update_parse_fields')) {
    /**
     * key=value fields of a marker or result line; reason= takes the rest of the line.
     *
     * @return array<string,string>
     */
    function agent_update_parse_fields(string $line): array {
        $fields = [];
        $line = trim($line);
        $reasonAt = strpos($line, 'reason=');
        if ($reasonAt !== false) {
            $fields['reason'] = trim(substr($line, $reasonAt + 7));
            $line = substr($line, 0, $reasonAt);
        }
        foreach (preg_split('/\s+/', trim($line)) ?: [] as $pair) {
            if (preg_match('/^([a-z_]+)=(.*)$/', $pair, $p)) {
                $fields[$p[1]] = $p[2];
            }
        }
        return $fields;
    }
}

if (!function_exists('agent_update_command_outcome')) {
    /**
     * What a reported agent update result means for the command row.
     *
     * @param array  $command  firewall_commands row (needs parameters)
     * @param string $reported Status the agent reported, already normalised ('completed', 'failed', ...)
     * @param string $output   Decoded command output
     * @return array{status:string, note:string, marker:?string}
     *         status: 'failed', or 'sent' (staged: awaiting the new agent's confirmation)
     */
    function agent_update_command_outcome(array $command, string $reported, string $output): array {
        $params = json_decode((string)($command['parameters'] ?? ''), true);
        $params = is_array($params) ? $params : [];
        $marker = agent_update_parse_marker($output);

        if ($reported !== 'completed') {
            return ['status' => 'failed', 'marker' => $marker['state'] ?? null,
                    'note' => "The agent reported the update as {$reported}."];
        }
        if ($marker === null) {
            return ['status' => 'failed', 'marker' => null,
                    'note' => 'The update printed no outcome marker, so it cannot be confirmed; recorded as failed.'];
        }
        if ($marker['state'] === 'STAGED') {
            $id = (string)($params['update_id'] ?? '');
            if ($id !== '' && ($marker['fields']['id'] ?? '') !== $id) {
                return ['status' => 'failed', 'marker' => 'STAGED',
                        'note' => 'The staged update carries another update id than this command; recorded as failed.'];
            }
            return ['status' => 'sent', 'marker' => 'STAGED',
                    'note' => 'Installed and verified on disk; waiting for the new agent to confirm it started.'];
        }
        return ['status' => 'failed', 'marker' => $marker['state'],
                'note' => 'Update failed: ' . ($marker['fields']['reason'] ?? 'no reason given')];
    }
}

if (!function_exists('agent_update_parse_report')) {
    /**
     * The agent_update_result line an agent 1.9.7+ sends at check-in, or null.
     *
     * @return array<string,string>|null result, id, from, to, at, reason
     */
    function agent_update_parse_report($line): ?array {
        if (!is_string($line) || strlen($line) > 600
            || !preg_match('/^result=(committed|rolled_back|abandoned) [A-Za-z0-9._:,\/+= -]*$/', $line)) {
            return null;
        }
        return agent_update_parse_fields($line);
    }
}

if (!function_exists('agent_update_settle')) {
    /**
     * Settle this firewall's agent update commands that wait for confirmation (status 'sent').
     *
     * @param int         $firewallId   Authenticated firewall
     * @param string      $agentVersion Version the agent reports in this check-in
     * @param string|null $reportLine   Its agent_update_result, if any
     * @return array<int,string> command id => new status, for the commands settled now
     */
    function agent_update_settle(int $firewallId, string $agentVersion, ?string $reportLine): array {
        $report = agent_update_parse_report($reportLine);
        $stmt = db()->prepare(
            "SELECT id, parameters, result, TIMESTAMPDIFF(MINUTE, sent_at, NOW()) AS age_min
               FROM firewall_commands
              WHERE firewall_id = ? AND action = 'agent_update' AND status = 'sent'"
        );
        $stmt->execute([$firewallId]);
        $settled = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $params = json_decode((string)($row['parameters'] ?? ''), true);
            $params = is_array($params) ? $params : [];
            $target = (string)($params['version'] ?? '');
            $uid = (string)($params['update_id'] ?? '');
            $status = null;
            $note = '';

            if ($report !== null && $uid !== '' && hash_equals($uid, (string)($report['id'] ?? ''))) {
                if ($report['result'] === 'committed' && $target !== '' && $agentVersion === $target) {
                    $status = 'completed';
                    $note = "Verified: agent {$target} started and stayed up (reported by the agent after its restart).";
                } elseif ($report['result'] !== 'committed') {
                    $status = 'failed';
                    $note = 'The update was ' . str_replace('_', ' ', $report['result']) . ' on the firewall: '
                          . ($report['reason'] ?? 'no reason given') . ". The agent reports version {$agentVersion}.";
                }
            }
            if ($status === null && (int)($row['age_min'] ?? 0) >= AGENT_UPDATE_CONFIRM_MINUTES) {
                $status = 'failed';
                $note = sprintf('Not confirmed: %d minutes after delivery the agent reports version %s%s. '
                    . 'The update was rolled back on the firewall, or the agent never came back with the new version.',
                    (int)$row['age_min'], $agentVersion !== '' ? $agentVersion : 'unknown',
                    $target !== '' ? ", not {$target}" : '');
            }
            if ($status === null) {
                continue;
            }
            $upd = db()->prepare(
                "UPDATE firewall_commands
                    SET status = ?, completed_at = NOW(),
                        result = CONCAT(COALESCE(result, ''), ?)
                  WHERE id = ? AND firewall_id = ? AND status = 'sent'"
            );
            $upd->execute([$status, "\n\n=== OPNManager ===\n" . $note, $row['id'], $firewallId]);
            if ($upd->rowCount() === 0) {
                continue;
            }
            $settled[(int)$row['id']] = $status;
            audit_log_agent($status === 'completed' ? 'agent.update.confirmed' : 'agent.update.failed', $firewallId, [
                'success'     => $status === 'completed',
                'object_type' => 'command',
                'object_id'   => (string)$row['id'],
                'message'     => substr($note, 0, 500),
                'metadata'    => ['target_version' => $target, 'reported_version' => $agentVersion,
                                  'update_id' => $uid, 'report' => $report['result'] ?? null],
            ]);
        }
        return $settled;
    }
}
