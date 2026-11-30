<?php
/**
 * Approved command catalogue: the allowlist for raw shell commands.
 *
 * The raw shell (api/queue_command.php) has three modes, set under Settings >
 * Security policy (raw_command_mode, see raw_command_mode() in agent_commands.php):
 *
 *   off       no raw commands at all (the default)
 *   approved  only commands that match an entry in this catalogue
 *   any       any command (the pre-3.83 behaviour of raw_command_enabled = 1)
 *
 * Before 3.83.0 the catalogue was edited on approved_commands.php but nothing
 * consulted it, and its validator matched with SQL LIKE, under which
 * 'ping -c 4 %' also approved 'ping -c 4 x; rm -rf /'. Matching is now done
 * here, and a wildcard can never carry shell syntax:
 *
 *   - the command must match the whole pattern, character for character,
 *     outside the wildcards;
 *   - each % stands for exactly one argument made only of letters, digits and
 *     . _ : / @ = + , -  (no spaces, quotes, ; | & $ ` < > ( ) or newlines),
 *     never starting with '-' (no extra options) and never containing '..';
 *   - commands containing a newline, carriage return or NUL never match.
 *
 * So whatever shell syntax a command contains was written by an administrator
 * into the pattern; an operator can only fill in plain arguments.
 *
 * @since 3.83.0
 */

const APPROVED_COMMAND_CATEGORIES = ['system', 'network', 'packages', 'services', 'logs', 'security', 'agent', 'files', 'backup'];
const APPROVED_COMMAND_RISKS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
// The agent kills every command at 300 seconds; a shorter catalogue timeout is
// enforced on the firewall with timeout(1), a longer one is capped there anyway.
const APPROVED_COMMAND_AGENT_TIMEOUT = 300;
const APPROVED_COMMAND_WILDCARD = '(?!-)(?:(?!\.\.)[A-Za-z0-9._:/@=+,\-])+';

if (!function_exists('approved_command_pattern_problem')) {
    /** Why a pattern cannot be stored, or null when it is acceptable. */
    function approved_command_pattern_problem(string $pattern): ?string {
        if (trim($pattern) === '') return 'The pattern is empty.';
        if ($pattern !== trim($pattern)) return 'The pattern must not start or end with whitespace.';
        if (strlen($pattern) > 500) return 'The pattern is longer than 500 characters.';
        if (preg_match('/[\r\n\0]/', $pattern)) return 'The pattern must be a single line.';
        if ($pattern[0] === '%') return 'The pattern must start with the command itself, not a wildcard.';
        if (str_contains($pattern, '%%')) return 'Two wildcards in a row are ambiguous; separate them.';
        return null;
    }
}

if (!function_exists('approved_command_regex')) {
    /** The anchored regular expression a pattern compiles to. */
    function approved_command_regex(string $pattern): string {
        $parts = array_map(fn($p) => preg_quote($p, '#'), explode('%', $pattern));
        return '#\A' . implode(APPROVED_COMMAND_WILDCARD, $parts) . '\z#';
    }
}

if (!function_exists('approved_command_matches')) {
    /** Whether a command matches one pattern under the rules above. */
    function approved_command_matches(string $pattern, string $command): bool {
        if ($command === '' || preg_match('/[\r\n\0]/', $command)) return false;
        if (approved_command_pattern_problem($pattern) !== null) return false;
        return preg_match(approved_command_regex($pattern), $command) === 1;
    }
}

if (!function_exists('approved_command_check')) {
    /**
     * Check a command against the catalogue.
     *
     * When several entries match, the strictest settings win: the highest risk,
     * confirmation if any entry asks for it, and the shortest timeout.
     *
     * @return array{approved:bool, matches:array<int,array>, risk:?string, requires_confirmation:bool, timeout_seconds:?int, description:?string}
     */
    function approved_command_check(string $command, ?array $catalogue = null): array {
        $command = trim($command);
        $catalogue ??= db()->query('SELECT * FROM approved_commands ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
        $matches = array_values(array_filter($catalogue, fn($row) => approved_command_matches((string)$row['command_pattern'], $command)));
        if (!$matches) {
            return ['approved' => false, 'matches' => [], 'risk' => null, 'requires_confirmation' => true, 'timeout_seconds' => null, 'description' => null];
        }
        $risk = 'LOW';
        foreach ($matches as $m) {
            if (array_search($m['risk_level'], APPROVED_COMMAND_RISKS, true) > array_search($risk, APPROVED_COMMAND_RISKS, true)) $risk = $m['risk_level'];
        }
        $timeouts = array_filter(array_map(fn($m) => (int)$m['timeout_seconds'], $matches), fn($t) => $t > 0);
        return [
            'approved' => true,
            'matches' => $matches,
            'risk' => $risk,
            'requires_confirmation' => (bool)array_filter($matches, fn($m) => (bool)$m['requires_confirmation']),
            'timeout_seconds' => $timeouts ? min($timeouts) : null,
            'description' => (string)$matches[0]['description'],
        ];
    }
}

if (!function_exists('approved_command_with_timeout')) {
    /** Wrap a command so the firewall stops it after the catalogue's timeout. */
    function approved_command_with_timeout(string $command, ?int $seconds): string {
        if ($seconds === null || $seconds <= 0 || $seconds >= APPROVED_COMMAND_AGENT_TIMEOUT) return $command;
        return '/usr/bin/timeout ' . $seconds . ' /bin/sh -c ' . escapeshellarg($command);
    }
}
