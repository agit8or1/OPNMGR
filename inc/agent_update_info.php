<?php
/**
 * Firmware update information in an agent check-in (roadmap agent.checkin_efficiency).
 *
 * Agents report whether OPNsense has updates either as top-level fields (updates_available, available_version; agent
 * 1.5+) or in an opnsense_updates object (agent 1.3+). Agent 1.9.8 checks hourly instead of on every check-in and adds
 * updates_checked_at, the Unix time of the check its values come from. A check-in that carries none of these says
 * nothing about updates: agent_checkin.php then keeps the stored values and their time (last_update_check) instead of
 * recording "no updates".
 */

if (!function_exists('agent_checkin_update_info')) {
    /**
     * Whether a check-in payload carries update information, and the time it was measured.
     *
     * @return array{checked_at: ?int}|null null when the payload has no update information; checked_at is the
     *         reported check time clamped to the last seven days (null when absent, malformed or in the future by more
     *         than five minutes, so the caller records the time of the check-in)
     */
    function agent_checkin_update_info(array $input): ?array {
        $has = array_key_exists('updates_available', $input)
            || (isset($input['opnsense_updates']) && is_array($input['opnsense_updates']) && array_key_exists('updates_available', $input['opnsense_updates']));
        if (!$has) {
            return null;
        }
        $checkedAt = null;
        $raw = $input['updates_checked_at'] ?? null;
        if ((is_int($raw) || (is_string($raw) && ctype_digit($raw))) && (int)$raw > 0) {
            $ts = (int)$raw;
            $now = time();
            if ($ts <= $now + 300) {
                $checkedAt = max($now - 7 * 86400, min($now, $ts));
            }
        }
        return ['checked_at' => $checkedAt];
    }
}
