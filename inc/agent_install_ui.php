<?php
/**
 * Agent install commands on pages: Add Firewall (create-and-enrol, an existing
 * firewall's fresh key, the install guide) and a pending firewall's page.
 *
 * The command itself comes from agent_install_command() (OPNsense) or
 * pfsense_install_command(), which show nothing unless the package is verified
 * and staged and pin its SHA-256. assets/js/agent_install.js adds an issued
 * enrollment key in the browser.
 */

require_once __DIR__ . '/agent_package.php';
require_once __DIR__ . '/pfsense_agent_package.php';

if (!function_exists('agent_install_code_html')) {
    /**
     * A copyable command. $cmd is an *_install_command() result; the text shown is
     * $shown (defaults to its command). The wrapper carries the pieces the browser
     * needs to rebuild it with an issued key.
     */
    function agent_install_code_html(array $cmd, ?string $shown = null): string {
        if (empty($cmd['ok'])) {
            return agent_install_unavailable_html($cmd);
        }
        $h = fn(string $s): string => htmlspecialchars($s, ENT_QUOTES);
        return '<div data-install-fetch="' . $h((string)($cmd['fetch'] ?? '')) . '" data-install-env="'
            . $h((string)json_encode(array_values(array_filter($cmd['env'] ?? [], fn($e) => !str_starts_with($e, 'OPNMGR_ENROLL_KEY=')))))
            . '"><code class="d-block p-2 my-1 border rounded">' . $h($shown ?? $cmd['command']) . '</code>'
            . '<button class="btn btn-sm btn-outline-secondary" type="button" onclick="copyInstallCmd(this)">'
            . '<i class="fas fa-copy me-1" aria-hidden="true"></i>Copy</button></div>';
    }
}

if (!function_exists('agent_install_platforms')) {
    /** The platform tabs, in order: id suffix => [label, family]. CE and Plus take the same agent. */
    function agent_install_platforms(): array {
        return ['Opn' => ['OPNsense', 'opnsense'], 'PfCe' => ['pfSense CE', 'pfsense'], 'PfPlus' => ['pfSense Plus', 'pfsense']];
    }
}

if (!function_exists('firewall_never_checked_in')) {
    /** A firewall created for enrolment whose agent has never reported. */
    function firewall_never_checked_in(array $firewall, array $agents = []): bool {
        if (($firewall['status'] ?? '') === 'pending') {
            return true;
        }
        return $agents === [] && empty($firewall['last_checkin']) && empty($firewall['agent_last_checkin']);
    }
}
