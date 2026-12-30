<?php
/**
 * Synthetic counter feeder for rule usage tests (roadmap rules.usage). Builds the reports an agent would send
 * (health.rule_counters) from a compact series and feeds them through the real ingestion (rule_usage_ingest). No
 * firewall is involved; the identities and numbers are invented.
 *
 *   rule_usage_feed($fw, [
 *       ['t' => $t0,          'boot' => 1, 'loaded' => $t0 - 60, 'rules' => ['tracker:1' => 0]],
 *       ['t' => $t0 + 3600,   'boot' => 1, 'loaded' => $t0 - 60, 'rules' => ['tracker:1' => 25]],
 *   ], $map);
 *
 * A rule key 'uuid:...' is sent as {uuid}, 'tracker:N' as {tracker}, anything else as {label}. 'bits' => 32 sends a
 * 32-bit counter width.
 */

if (!function_exists('rule_usage_feed_report')) {
    function rule_usage_feed_report(array $s): array
    {
        $rules = [];
        foreach ($s['rules'] as $k => $p) {
            $rec = str_starts_with($k, 'uuid:') ? ['uuid' => substr($k, 5)] : (str_starts_with($k, 'tracker:') ? ['tracker' => substr($k, 8)] : ['label' => $k]);
            $rules[] = $rec + ['packets' => $p, 'bytes' => is_int($p) ? $p * 100 : $p];
        }
        return ['source' => 'pf_counters', 'agent_time' => $s['t'] + ($s['skew'] ?? 0), 'boot_time' => $s['boot'] ?? 1700000000,
                'ruleset_loaded_at' => isset($s['loaded']) ? $s['loaded'] + ($s['skew'] ?? 0) : null, 'counter_bits' => $s['bits'] ?? 64, 'rules' => $rules];
    }

    /** Feed a series; returns the ingestion results. */
    function rule_usage_feed(int $firewallId, array $series, ?array $map): array
    {
        $out = [];
        foreach ($series as $s) {
            $out[] = rule_usage_ingest($firewallId, rule_usage_feed_report($s), ['now' => $s['t'], 'map' => $map]);
        }
        return $out;
    }
}
