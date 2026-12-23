<?php
/**
 * The label and tone of a security profile's compliance state, for every page that shows it (firewall page, Security
 * Center, dashboard). One definition: it was copied three times.
 *
 * 3.140.0: blue (info) only when the profile is applied and matches the firewall; a profile that is not applied yet is
 * yellow (warning), like a drifted one: in both cases the firewall is not protected the way the profile says.
 */

if (!function_exists('security_compliance_label')) {
    /** @return array{0:string,1:string} [label, tone] */
    function security_compliance_label(?string $state): array
    {
        return ['compliant' => ['Match', 'info'], 'exception' => ['Match (exception)', 'info'], 'drifted' => ['Drifted', 'warning'],
                'pending' => ['Not applied yet', 'warning'], 'conflict' => ['Conflict', 'danger'], 'invalid' => ['Invalid', 'danger'],
                'unknown' => ['Unknown', 'neutral']][$state ?? 'unknown'] ?? ['Not evaluated yet', 'neutral'];
    }
}

if (!function_exists('security_compliance_pulse')) {
    /** 3.143.0: " status-pulse" for a profile that is not pushed yet (the yellow badge pulses), '' otherwise. */
    function security_compliance_pulse(?string $state): string
    {
        return $state === 'pending' ? ' status-pulse' : '';
    }
}
