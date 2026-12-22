<?php
/**
 * Customer mapping suggestions for a connection (3.87.0). Suggestions only: an administrator confirms every
 * mapping, and an ambiguous candidate is never suggested.
 *
 * Signals, strongest first: the peer's own grant naming our customer id (from its signed pairing result or its
 * capabilities), a customer-directory link on the connection (3.138.0), an earlier mapping of this customer on this connection, an exact name match, the customer code
 * equal to the peer's label or id, a normalised name match (case, punctuation and legal suffixes ignored).
 */

require_once __DIR__ . '/core.php';

if (!function_exists('connect_mapping_suggestions')) {
    function connect_normalise_name(string $s): string
    {
        $s = mb_strtolower(trim($s));
        $s = preg_replace('/[^\p{L}\p{N} ]+/u', ' ', $s);
        $s = preg_replace('/\b(inc|incorporated|llc|ltd|limited|gmbh|ag|bv|sa|sarl|corp|corporation|co|company|plc|pty|the)\b/u', ' ', $s);
        return trim(preg_replace('/\s+/', ' ', $s));
    }

    /**
     * @param array $proposed [['id' => peer tenant id, 'label' => name], ...] from the peer
     * @return array<int, array{tenant:string, confidence:string, reason:string}> customer id => suggestion
     */
    function connect_mapping_suggestions(int $connectionId, array $proposed): array
    {
        $customers = db()->query('SELECT id, name, code FROM customers WHERE is_active = 1')->fetchAll(PDO::FETCH_ASSOC);
        $out = [];
        // 1. The peer's own grants for our ids.
        $g = db()->prepare("SELECT customer_id, remote_tenant_id FROM connect_tenant_grants WHERE connection_id = ? AND direction = 'peer' AND active = 1");
        $g->execute([$connectionId]);
        foreach ($g->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $out[(int)$r['customer_id']] = ['tenant' => $r['remote_tenant_id'], 'confidence' => 'high', 'reason' => 'the peer granted this customer under that id'];
        }
        // 1b. A customer-directory link on this connection (3.138.0): the administrator already confirmed it is the same
        //     company. Still only a suggestion for the tenant grant: access is approved separately.
        try {
            $dl = db()->prepare('SELECT customer_id, remote_id FROM connect_directory_links WHERE connection_id = ?');
            $dl->execute([$connectionId]);
            foreach ($dl->fetchAll(PDO::FETCH_ASSOC) as $r) {
                if (!isset($out[(int)$r['customer_id']])) {
                    $out[(int)$r['customer_id']] = ['tenant' => $r['remote_id'], 'confidence' => 'high', 'reason' => 'linked in the customer directory'];
                }
            }
        } catch (PDOException $e) {
            // Before migration 0084: no directory links yet.
        }
        // 2. Earlier mapping on this connection (mapping history).
        $h = db()->prepare("SELECT customer_id, detail FROM connect_mapping_history WHERE connection_id = ? AND action = 'grant' ORDER BY id DESC");
        $h->execute([$connectionId]);
        foreach ($h->fetchAll(PDO::FETCH_ASSOC) as $r) {
            if ($r['customer_id'] !== null && !isset($out[(int)$r['customer_id']]) && preg_match("/peer's (\S+)$/", (string)$r['detail'], $m)) {
                $out[(int)$r['customer_id']] = ['tenant' => $m[1], 'confidence' => 'high', 'reason' => 'mapped to this id before on this connection'];
            }
        }
        // 3-5. Proposed tenants by name and code; a candidate matching more than one customer (or vice versa) is skipped.
        $byLevel = ['exact' => [], 'code' => [], 'normalised' => []];
        foreach ($proposed as $p) {
            $tid = (string)($p['id'] ?? '');
            $label = (string)($p['label'] ?? '');
            if ($tid === '' || $label === '') {
                continue;
            }
            foreach ($customers as $cu) {
                if (strcasecmp(trim($cu['name']), trim($label)) === 0) {
                    $byLevel['exact'][(int)$cu['id']][] = $tid;
                } elseif ($cu['code'] !== null && $cu['code'] !== '' && (strcasecmp($cu['code'], $label) === 0 || strcasecmp($cu['code'], $tid) === 0)) {
                    $byLevel['code'][(int)$cu['id']][] = $tid;
                } elseif (connect_normalise_name($cu['name']) !== '' && connect_normalise_name($cu['name']) === connect_normalise_name($label)) {
                    $byLevel['normalised'][(int)$cu['id']][] = $tid;
                }
            }
        }
        $used = array_column($out, 'tenant');
        $meta = ['exact' => ['high', 'exact name match'], 'code' => ['medium', 'customer code matches'], 'normalised' => ['medium', 'names match ignoring case, punctuation and legal suffixes']];
        foreach ($byLevel as $level => $cands) {
            $tenantCount = array_count_values(array_merge(...array_values($cands ?: [[]])));
            foreach ($cands as $cid => $tids) {
                $tids = array_values(array_unique($tids));
                if (isset($out[$cid]) || count($tids) !== 1 || ($tenantCount[$tids[0]] ?? 0) > 1 || in_array($tids[0], $used, true)) {
                    continue;   // already decided, or ambiguous: never suggested
                }
                $out[$cid] = ['tenant' => $tids[0], 'confidence' => $meta[$level][0], 'reason' => $meta[$level][1]];
                $used[] = $tids[0];
            }
        }
        return $out;
    }
}
