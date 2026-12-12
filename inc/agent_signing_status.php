<?php
/**
 * Can the fleet actually satisfy the configured agent signing policy?
 *
 * The server side of request signing is complete: HMAC-SHA256 verification, a
 * freshness window, nonce replay rejection, a per-firewall ratchet, and three
 * fleet-wide policy modes. The check-in response even hands the agent its
 * signing secret and the canonical string to sign, with the note "Sign requests
 * once supported."
 *
 * It never was. No agent release has contained a single line of signing code -
 * no HMAC, no X-OPNMGR-Signature header, and the agent does not even store the
 * api_secret the server sends it. agent_signing_supported is 0 for every
 * firewall because no agent has ever produced a signature.
 *
 * That makes `agent_auth_mode = require_signed` a trap. It reads as the
 * hardened option and would refuse every check-in in the fleet, and the setting
 * has no UI, so it can only be set by someone who went looking for it in the
 * database - exactly the person most likely to choose it.
 *
 * The policy is deliberately NOT overridden here. Silently downgrading a
 * security setting is the failure this codebase is full of. Instead the
 * condition is made loud, in the interface, where it can be acted on - the
 * fleet going quiet is survivable and reversible; a security control that
 * pretends to be on is not.
 *
 * @since 3.43.0
 */

require_once __DIR__ . '/agent_auth_policy.php';

if (!function_exists('agent_signing_status')) {
    /**
     * Since 3.85.0 the mode is the one actually enforced (agent_auth_policy():
     * missing/invalid/unacknowledged resolve to require_signed), and only
     * enrolled firewalls without a legacy exemption count: an empty fleet, or
     * one whose laggards are exempt, is not refused by require_signed.
     *
     * @return array{mode:string, supported:int, total:int, satisfiable:bool, implemented:bool, refused:int}
     */
    function agent_signing_status(): array
    {
        $mode = agent_auth_policy()['mode'];
        $supported = 0;
        $total = 0;
        $refused = 0;

        try {
            $row = db()->query(
                "SELECT COUNT(*) AS total,
                        SUM(CASE WHEN agent_signing_supported = 1 THEN 1 ELSE 0 END) AS signing
                   FROM firewalls WHERE hardware_id IS NOT NULL AND hardware_id <> ''"
            )->fetch(PDO::FETCH_ASSOC);
            $total     = (int) ($row['total'] ?? 0);
            $supported = (int) ($row['signing'] ?? 0);
            try {
                $refused = (int) db()->query(
                    "SELECT COUNT(*) FROM firewalls
                      WHERE hardware_id IS NOT NULL AND hardware_id <> '' AND agent_signing_supported = 0
                        AND (agent_auth_legacy_until IS NULL OR agent_auth_legacy_until <= NOW())"
                )->fetchColumn();
            } catch (Throwable $e) {
                $refused = $total - $supported; // migration 0037 not applied yet
            }
        } catch (Throwable $e) {
            error_log('OPNMGR: could not read agent signing status: ' . $e->getMessage());
        }

        // require_signed refuses every enrolled agent that cannot sign and has
        // no exemption. Any other mode tolerates them, so it is satisfiable
        // whatever the fleet supports.
        $satisfiable = $mode !== 'require_signed' || $refused === 0;

        return [
            'mode'        => $mode,
            'supported'   => $supported,
            'total'       => $total,
            'refused'     => $refused,
            'satisfiable' => $satisfiable,
            'implemented' => $supported > 0,
        ];
    }
}

if (!function_exists('agent_signing_banner')) {
    /**
     * Warnings for the interface, or '' when the configured policy is clean
     * and workable: legacy mode in force, a stored mode being overridden, or
     * require_signed refusing firewalls.
     */
    function agent_signing_banner(): string
    {
        $out = '';
        try {
            $out .= agent_auth_status_banner();
            $s = agent_signing_status();
        } catch (Throwable $e) {
            return $out;
        }

        if ($s['satisfiable']) {
            return $out;
        }

        return $out . '<div class="alert alert-danger mb-3" role="alert">'
             . '<i class="fas fa-key me-2"></i>'
             . '<strong>Agent signing is required but not every agent signs.</strong> '
             . '<code>agent_auth_mode</code> is enforcing <code>require_signed</code>, and '
             . (int) $s['refused'] . ' of ' . (int) $s['total'] . ' enrolled firewalls run an agent that '
             . 'has never signed and hold no exemption. Those agents are being refused at check-in.'
             . '<div class="small mt-2">Request signing arrived in agent 1.6.4; any agent '
             . 'older than that cannot produce a signature, and an agent that has never '
             . 'signed has not yet proven it can. Upgrade the affected firewalls, grant them a '
             . 'time-limited legacy exemption, or (with a recorded reason) enable '
             . '<code>compatibility</code> on <a class="alert-link" href="/agent_authentication.php">Agent authentication</a> '
             . 'to restore check-ins.</div>'
             . '</div>';
    }
}
