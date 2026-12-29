<?php
/**
 * Guided MSP onboarding: import, validation, deduplication and batch storage (docs/ONBOARDING.md).
 *
 * An import is a CSV upload or a selection of firewalls that belong to no customer yet. Every input line becomes an
 * onboarding_rows row with a status (valid, invalid, duplicate, conflict) and messages. Nothing outside the
 * onboarding tables changes until the batch is applied (inc/onboarding_apply.php); a draft is a dry run.
 *
 * Safety rules:
 *   - The CSV is bounded (OB_CSV_MAX_BYTES, OB_CSV_MAX_ROWS, OB_FIELD_MAX), has a strict header (only OB_COLUMNS),
 *     and a file with any column that looks like a credential (password, secret, key, token ...) is refused whole:
 *     onboarding never accepts or stores credentials.
 *   - Customer scope (inc/scope.php): a scoped technician can only name customers in their scope, and only sees
 *     firewalls of those customers; a customer or firewall outside the scope answers exactly like one that does not
 *     exist. Only unrestricted staff create customers or take firewalls that belong to no customer yet.
 *   - A firewall that belongs to another customer, or to another site of the same customer, is a conflict: onboarding
 *     never moves a device away from earlier history.
 *   - Customers whose names differ only in case, punctuation or a legal suffix ("Acme Dental, Inc." and
 *     "acme dental") are flagged, never merged or duplicated silently. Different names ("Acme Dental" and
 *     "Acme Dental Group") are different customers.
 *   - Importing the same input again (same user, same normalised content) returns the existing batch.
 *
 * Supported platforms: OPNsense and pfSense firewalls already enrolled through the agent. There are no vendor APIs.
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/customers.php';
require_once __DIR__ . '/vpn/util.php';

if (!defined('OB_CSV_MAX_BYTES')) {
    define('OB_CSV_MAX_BYTES', 262144);
    define('OB_CSV_MAX_ROWS', 500);
    define('OB_FIELD_MAX', 255);
    define('OB_COLUMNS', ['customer', 'site', 'hostname', 'hardware_id', 'firewall_id', 'timezone', 'group', 'wan_provider',
                          'wan_circuit_id', 'wan_down_mbps', 'wan_up_mbps', 'lan_subnet', 'blueprint', 'notes']);
    define('OB_REQUIRED_COLUMNS', ['customer', 'site']);
    // A header naming any of these is a credential column: the whole file is refused.
    define('OB_CREDENTIAL_PATTERN', '/pass|secret|token|key|psk|credential|auth|private|cert/i');
}

if (!function_exists('ob_parse_csv')) {
    /**
     * Parse and bound-check an uploaded CSV. Returns the data rows keyed by input line number.
     *
     * @return array{ok:bool, error:string, rows:array<int, array<string,string>>}
     */
    function ob_parse_csv(string $content): array {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'rows' => []];
        if ($content === '' || strlen($content) > OB_CSV_MAX_BYTES) {
            return $fail('The file is empty or larger than ' . (OB_CSV_MAX_BYTES / 1024) . ' KB.');
        }
        $content = (string)preg_replace('/^\xEF\xBB\xBF/', '', $content);
        if (!mb_check_encoding($content, 'UTF-8')) {
            return $fail('The file is not UTF-8 text.');
        }
        $lines = preg_split('/\r\n|\r|\n/', $content) ?: [];
        $header = ob_parse_header((string)array_shift($lines));
        if (!$header['ok']) {
            return $fail($header['error']);
        }
        $rows = [];
        foreach ($lines as $i => $line) {
            if (trim($line) === '') {
                continue;
            }
            $cells = str_getcsv($line, ',', '"', '');
            if (count($cells) !== count($header['columns'])) {
                return $fail(sprintf('Line %d has %d fields; the header has %d.', $i + 2, count($cells), count($header['columns'])));
            }
            if (count($rows) >= OB_CSV_MAX_ROWS) {
                return $fail('The file has more than ' . OB_CSV_MAX_ROWS . ' rows. Split it into several imports.');
            }
            $rows[$i + 2] = array_combine($header['columns'], array_map(fn($c) => trim((string)$c), $cells));
        }
        return $rows ? ['ok' => true, 'error' => '', 'rows' => $rows] : $fail('The file has a header but no rows.');
    }

    /**
     * Validate the header line: known columns only, required columns present, no duplicates, no credential columns.
     *
     * @return array{ok:bool, error:string, columns:string[]}
     */
    function ob_parse_header(string $line): array {
        $cols = array_map(fn($c) => strtolower(trim((string)$c)), str_getcsv($line, ',', '"', ''));
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'columns' => []];
        $credential = array_values(array_filter($cols, fn($c) => preg_match(OB_CREDENTIAL_PATTERN, $c) === 1));
        if ($credential) {
            return $fail('Refused: the file has credential columns (' . implode(', ', array_map(fn($c) => mb_substr($c, 0, 40), $credential))
                . '). Onboarding never accepts passwords, keys, secrets or tokens; remove those columns.');
        }
        $unknown = array_values(array_diff($cols, OB_COLUMNS));
        if ($unknown) {
            return $fail('Unknown columns: ' . implode(', ', array_map(fn($c) => mb_substr($c, 0, 40), $unknown))
                . '. Allowed: ' . implode(', ', OB_COLUMNS) . '.');
        }
        if (count($cols) !== count(array_unique($cols))) {
            return $fail('A column appears more than once in the header.');
        }
        $missing = array_values(array_diff(OB_REQUIRED_COLUMNS, $cols));
        if ($missing) {
            return $fail('Missing required columns: ' . implode(', ', $missing) . '.');
        }
        return ['ok' => true, 'error' => '', 'columns' => $cols];
    }
}

if (!function_exists('ob_customer_key')) {
    /** Comparison key for "the same customer written differently": case, punctuation, spacing and legal suffixes. */
    function ob_customer_key(string $name): string {
        $k = strtolower((string)preg_replace('/[^\p{L}\p{N}]+/u', ' ', $name));
        $k = (string)preg_replace('/\b(inc|incorporated|ltd|limited|llc|llp|plc|gmbh|ag|bv|sa|sarl|corp|corporation|co|company|pty)\b/', ' ', $k);
        return trim((string)preg_replace('/\s+/', ' ', $k));
    }

    /** Case-insensitive exact name (whitespace collapsed). */
    function ob_name_lower(string $name): string {
        return mb_strtolower(trim((string)preg_replace('/\s+/u', ' ', $name)));
    }
}

if (!function_exists('ob_context')) {
    /**
     * What validation looks rows up against, read once per import: the customers, groups and blueprints visible to
     * the current user, and whether that user is unrestricted.
     */
    function ob_context(): array {
        $unrestricted = scope_customer_ids() === null;
        $customers = [];
        foreach (customer_list() as $c) {
            $customers[] = ['id' => (int)$c['id'], 'name' => (string)$c['name'], 'lower' => ob_name_lower((string)$c['name']),
                            'key' => ob_customer_key((string)$c['name']), 'offboarded' => !empty($c['offboarded_at'])];
        }
        $groups = [];
        foreach (db()->query('SELECT id, name, customer_id FROM firewall_groups')->fetchAll(PDO::FETCH_ASSOC) as $g) {
            $cid = $g['customer_id'] === null ? null : (int)$g['customer_id'];
            if (($cid === null && $unrestricted) || ($cid !== null && scope_can_customer($cid))) {
                $groups[] = ['id' => (int)$g['id'], 'lower' => ob_name_lower((string)$g['name']), 'customer_id' => $cid];
            }
        }
        return ['unrestricted' => $unrestricted, 'customers' => $customers, 'groups' => $groups, 'blueprints' => ob_blueprints_visible()];
    }

    /** Blueprints the current user may use: their customers' and, for unrestricted staff, the global ones. */
    function ob_blueprints_visible(): array {
        $out = [];
        foreach (db()->query('SELECT * FROM onboarding_blueprints ORDER BY name')->fetchAll(PDO::FETCH_ASSOC) as $b) {
            $cid = $b['customer_id'] === null ? null : (int)$b['customer_id'];
            if ($cid === null ? scope_customer_ids() === null : scope_can_customer($cid)) {
                $out[] = $b;
            }
        }
        return $out;
    }
}

if (!function_exists('ob_validate_row')) {
    /**
     * Validate and resolve one input row against the context. Never writes.
     *
     * @param array<string,string> $in
     */
    function ob_validate_row(int $line, array $in, array $ctx): array {
        $r = ['line' => $line, 'input' => $in, 'customer_name' => $in['customer'] ?? '', 'customer_id' => null, 'customer_lower' => '',
              'customer_key' => '', 'site_name' => $in['site'] ?? '', 'site_id' => null, 'firewall_id' => null, 'identity' => null,
              'group_id' => null, 'blueprint_id' => null, 'timezone' => null, 'lan_subnet' => null, 'circuit' => [],
              'firewall' => null, 'status' => 'valid', 'messages' => []];
        ob_check_fields($r);
        if (!ob_has_error($r)) {
            ob_resolve_customer($r, $ctx);
        }
        if (!ob_has_error($r)) {
            ob_resolve_site($r);
            ob_resolve_firewall($r, $ctx);
            ob_resolve_group_blueprint($r, $ctx);
        }
        $r['status'] = ob_has_error($r) ? 'invalid' : 'valid';
        return $r;
    }

    function ob_msg(array &$r, string $level, string $text): void {
        $r['messages'][] = ['level' => $level, 'text' => $text];
    }

    function ob_has_error(array $r): bool {
        foreach ($r['messages'] as $m) {
            if ($m['level'] === 'error') {
                return true;
            }
        }
        return false;
    }

    /** Field formats and lengths. */
    function ob_check_fields(array &$r): void {
        $in = $r['input'];
        foreach ($in as $k => $v) {
            if (mb_strlen((string)$v) > OB_FIELD_MAX || preg_match('/[\x00-\x1F\x7F]/', (string)$v)) {
                ob_msg($r, 'error', "Field {$k} is longer than " . OB_FIELD_MAX . ' characters or has control characters.');
                return;
            }
        }
        $checks = [
            'customer'      => [fn($v) => $v !== '', 'A customer name is required.'],
            'site'          => [fn($v) => $v !== '', 'A site name is required.'],
            'firewall_id'   => [fn($v) => $v === '' || (ctype_digit($v) && (int)$v > 0), 'firewall_id must be a positive whole number.'],
            'hardware_id'   => [fn($v) => $v === '' || preg_match('/^[A-Za-z0-9:._-]{1,64}$/', $v) === 1, 'hardware_id has characters other than letters, digits and : . _ -'],
            'hostname'      => [fn($v) => $v === '' || preg_match('/^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/', $v) === 1, 'hostname is not a valid host name.'],
            'timezone'      => [fn($v) => $v === '' || valid_timezone($v) !== null, 'timezone is not a valid time zone (e.g. America/New_York).'],
            'lan_subnet'    => [fn($v) => $v === '' || (str_contains($v, '/') && vpn_cidr($v) !== null), 'lan_subnet must be an IPv4 network such as 192.168.10.0/24.'],
            'wan_down_mbps' => [fn($v) => $v === '' || (ctype_digit($v) && (int)$v >= 1 && (int)$v <= 1000000), 'wan_down_mbps must be 1 to 1000000.'],
            'wan_up_mbps'   => [fn($v) => $v === '' || (ctype_digit($v) && (int)$v >= 1 && (int)$v <= 1000000), 'wan_up_mbps must be 1 to 1000000.'],
        ];
        foreach ($checks as $field => [$ok, $text]) {
            if (!$ok((string)($in[$field] ?? ''))) {
                ob_msg($r, 'error', $text);
            }
        }
        $r['timezone'] = valid_timezone($in['timezone'] ?? '');
        $r['lan_subnet'] = ($in['lan_subnet'] ?? '') !== '' ? vpn_cidr_norm($in['lan_subnet']) : null;
        $r['circuit'] = array_filter(['provider' => $in['wan_provider'] ?? '', 'circuit_id' => $in['wan_circuit_id'] ?? '',
                                      'down_mbps' => $in['wan_down_mbps'] ?? '', 'up_mbps' => $in['wan_up_mbps'] ?? ''], fn($v) => $v !== '');
    }

    /** Existing customer in scope, a new one (unrestricted staff only), or an error. Similar names are flagged. */
    function ob_resolve_customer(array &$r, array $ctx): void {
        $lower = ob_name_lower($r['customer_name']);
        $key = ob_customer_key($r['customer_name']);
        $r['customer_lower'] = $lower;
        $r['customer_key'] = $key !== '' ? $key : $lower;
        foreach ($ctx['customers'] as $c) {
            if ($c['lower'] === $lower) {
                if ($c['offboarded']) {
                    ob_msg($r, 'error', 'This customer has been offboarded; onboarding into it is refused.');
                    return;
                }
                $r['customer_id'] = $c['id'];
                $r['customer_name'] = $c['name'];
                return;
            }
        }
        if (!$ctx['unrestricted']) {
            ob_msg($r, 'error', 'Customer not found in your customer scope.');
            return;
        }
        foreach ($ctx['customers'] as $c) {
            if ($key !== '' && $c['key'] === $key) {
                ob_msg($r, 'error', "A customer with a very similar name exists (\"{$c['name']}\"). Use its exact name, or rename one of them first.");
                return;
            }
        }
        ob_msg($r, 'info', 'New customer: it is created when the batch is applied.');
    }

    function ob_resolve_site(array &$r): void {
        if ($r['customer_id'] === null) {
            ob_msg($r, 'info', 'New site: it is created when the batch is applied.');
            return;
        }
        $s = db()->prepare('SELECT id, timezone FROM sites WHERE customer_id = ? AND LOWER(name) = ?');
        $s->execute([$r['customer_id'], ob_name_lower($r['site_name'])]);
        $site = $s->fetch(PDO::FETCH_ASSOC);
        if (!$site) {
            ob_msg($r, 'info', 'New site: it is created when the batch is applied.');
            return;
        }
        $r['site_id'] = (int)$site['id'];
        if ($r['timezone'] !== null && $site['timezone'] !== null && $site['timezone'] !== $r['timezone']) {
            ob_msg($r, 'warning', "The existing site uses time zone {$site['timezone']}; it is not changed.");
        }
    }
}

if (!function_exists('ob_resolve_firewall')) {
    /**
     * Match the row to an enrolled firewall by firewall_id, hardware_id or hostname (in that order; when several are
     * given they must name the same firewall). A firewall outside the user's scope is "not found".
     */
    function ob_resolve_firewall(array &$r, array $ctx): void {
        $in = $r['input'];
        $found = [];
        foreach (['firewall_id' => 'id = ?', 'hardware_id' => 'hardware_id = ?', 'hostname' => 'LOWER(hostname) = LOWER(?)'] as $field => $where) {
            $v = (string)($in[$field] ?? '');
            if ($v === '') {
                continue;
            }
            $s = db()->prepare("SELECT id, hostname, hardware_id, customer_id, site_id, agent_disabled_at FROM firewalls WHERE {$where} LIMIT 3");
            $s->execute([$v]);
            $hits = array_values(array_filter($s->fetchAll(PDO::FETCH_ASSOC), fn($f) => ob_firewall_visible($f, $ctx)));
            $found[$field] = $hits;
        }
        if (!$found) {
            $r['identity'] = null;
            ob_msg($r, 'info', 'No firewall named on this row: the site is prepared and the firewall can be enrolled later.');
            return;
        }
        ob_pick_firewall($r, $found);
    }

    function ob_firewall_visible(array $f, array $ctx): bool {
        if ($ctx['unrestricted']) {
            return true;
        }
        return $f['customer_id'] !== null && scope_can_customer((int)$f['customer_id']);
    }

    /** Decide the firewall from the lookups, then check its current ownership. */
    function ob_pick_firewall(array &$r, array $found): void {
        if (count($found['hostname'] ?? []) > 1) {
            ob_msg($r, 'error', 'The hostname matches more than one firewall; add hardware_id or firewall_id.');
            return;
        }
        $ids = [];
        foreach ($found as $field => $hits) {
            $ids[$field] = $hits ? (int)$hits[0]['id'] : null;
        }
        $distinct = array_unique(array_filter($ids, fn($v) => $v !== null));
        if (count($distinct) > 1 || ($distinct && in_array(null, $ids, true))) {
            ob_msg($r, 'error', 'firewall_id, hardware_id and hostname do not name the same firewall.');
            return;
        }
        if (!$distinct) {
            if (isset($found['firewall_id'])) {
                ob_msg($r, 'error', 'Firewall not found.');
                return;
            }
            $r['identity'] = ($r['input']['hardware_id'] ?? '') !== '' ? 'hw:' . $r['input']['hardware_id'] : 'host:' . strtolower($r['input']['hostname']);
            ob_msg($r, 'warning', 'No enrolled firewall matches; the site is prepared and the firewall can be enrolled later.');
            return;
        }
        $fw = null;
        foreach ($found as $hits) {
            $fw = $fw ?? ($hits[0] ?? null);
        }
        ob_check_ownership($r, $fw);
    }

    /** A matched firewall must be unassigned, or already in this customer without a site, or already in place. */
    function ob_check_ownership(array &$r, array $fw): void {
        $r['firewall_id'] = (int)$fw['id'];
        $r['identity'] = 'fw:' . (int)$fw['id'];
        $r['firewall'] = ['hostname' => $fw['hostname'], 'customer_id' => $fw['customer_id'] === null ? null : (int)$fw['customer_id'],
                          'site_id' => $fw['site_id'] === null ? null : (int)$fw['site_id']];
        if (!empty($fw['agent_disabled_at'])) {
            ob_msg($r, 'error', 'This firewall\'s agent access is disabled (its customer was offboarded).');
            return;
        }
        $cur = $r['firewall']['customer_id'];
        if ($cur === null) {
            return;
        }
        if ($r['customer_id'] === null || $cur !== $r['customer_id']) {
            ob_msg($r, 'error', 'This firewall already belongs to another customer; onboarding never moves it.');
            return;
        }
        $site = $r['firewall']['site_id'];
        if ($site !== null && $site !== $r['site_id']) {
            ob_msg($r, 'error', 'This firewall is already assigned to another site of this customer; onboarding never moves it.');
        }
    }

    /** Optional device group (an existing firewall group compatible with the customer) and blueprint, by name. */
    function ob_resolve_group_blueprint(array &$r, array $ctx): void {
        $g = ob_name_lower((string)($r['input']['group'] ?? ''));
        if ($g !== '') {
            $match = ob_pick_by_customer(array_filter($ctx['groups'], fn($x) => $x['lower'] === $g), $r['customer_id']);
            if ($match === null) {
                ob_msg($r, 'error', 'Device group not found (groups are created on Fleet > Groups; a customer\'s group must be that customer\'s).');
            } else {
                $r['group_id'] = $match['id'];
                if ($r['firewall_id'] === null) {
                    ob_msg($r, 'warning', 'The device group is ignored: there is no firewall on this row.');
                }
            }
        }
        $b = ob_name_lower((string)($r['input']['blueprint'] ?? ''));
        if ($b !== '') {
            $list = array_map(fn($x) => ['id' => (int)$x['id'], 'customer_id' => $x['customer_id'] === null ? null : (int)$x['customer_id'],
                                         'lower' => ob_name_lower((string)$x['name'])], $ctx['blueprints']);
            $match = ob_pick_by_customer(array_filter($list, fn($x) => $x['lower'] === $b), $r['customer_id']);
            if ($match === null) {
                ob_msg($r, 'error', 'Blueprint not found.');
            } else {
                $r['blueprint_id'] = $match['id'];
            }
        }
    }

    /** From same-named candidates, the one for this customer, else the fleet-wide one. */
    function ob_pick_by_customer(array $candidates, ?int $customerId): ?array {
        $global = null;
        foreach ($candidates as $c) {
            if ($customerId !== null && $c['customer_id'] === $customerId) {
                return $c;
            }
            if ($c['customer_id'] === null) {
                $global = $c;
            }
        }
        return $global;
    }
}

if (!function_exists('ob_cross_check')) {
    /**
     * Batch-level checks over validated rows: duplicates (same customer and identity, or same customer and site with
     * no device, repeated) and conflicts (one identity claimed for different customers or sites; similar new customer
     * names within the file).
     *
     * @param array<int,array> $rows validated rows, in input order
     * @return array<int,array>
     */
    function ob_cross_check(array $rows): array {
        $seen = $claims = [];
        foreach ($rows as $i => $r) {
            if ($r['status'] !== 'valid') {
                continue;
            }
            $place = $r['customer_lower'] . '|' . ob_name_lower($r['site_name']);
            $dupKey = $r['identity'] !== null ? $r['customer_lower'] . '|' . $r['identity'] . '|' . $place : 'site|' . $place;
            if (isset($seen[$dupKey])) {
                $rows[$i]['status'] = 'duplicate';
                ob_msg($rows[$i], 'warning', 'Duplicate of line ' . $seen[$dupKey] . '; skipped.');
                continue;
            }
            $seen[$dupKey] = $r['line'];
            if ($r['identity'] !== null) {
                $claims[$r['identity']][$place][] = $i;
            }
        }
        foreach ($claims as $places) {
            if (count($places) < 2) {
                continue;
            }
            $all = array_merge(...array_values($places));
            $lines = implode(', ', array_map(fn($i) => $rows[$i]['line'], $all));
            foreach ($all as $i) {
                $rows[$i]['status'] = 'conflict';
                ob_msg($rows[$i], 'error', "The same firewall is claimed for different customers or sites (lines {$lines}).");
            }
        }
        return ob_flag_similar_new_customers($rows);
    }

    function ob_flag_similar_new_customers(array $rows): array {
        $byKey = [];
        foreach ($rows as $i => $r) {
            if ($r['customer_id'] === null && in_array($r['status'], ['valid', 'duplicate'], true)) {
                $byKey[$r['customer_key']][$r['customer_lower']][] = $i;
            }
        }
        foreach ($byKey as $variants) {
            if (count($variants) < 2) {
                continue;
            }
            foreach (array_merge(...array_values($variants)) as $i) {
                $rows[$i]['status'] = 'conflict';
                ob_msg($rows[$i], 'error', 'Several spellings of one new customer in this file (' . implode(' / ', array_keys($variants)) . '); use one.');
            }
        }
        return $rows;
    }
}

if (!function_exists('ob_import')) {
    /**
     * Validate input rows and store them as a draft batch. The same user importing the same normalised content again
     * gets the existing draft or applied batch back, unchanged.
     *
     * @param array<int, array<string,string>> $input line => fields
     * @return array{ok:bool, error:string, batch_id:int, reused:bool}
     */
    function ob_import(string $source, array $input, ?string $filename = null, ?int $blueprintId = null): array {
        if (!in_array($source, ['csv', 'inventory'], true) || !$input) {
            return ['ok' => false, 'error' => 'Nothing to import.', 'batch_id' => 0, 'reused' => false];
        }
        $hash = ob_content_hash($source, $input);
        $userId = isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null;
        $s = db()->prepare("SELECT id FROM onboarding_batches WHERE content_sha256 = ? AND created_by_user_id <=> ? AND status IN ('draft','applied') ORDER BY id DESC LIMIT 1");
        $s->execute([$hash, $userId]);
        $existing = $s->fetchColumn();
        if ($existing !== false) {
            return ['ok' => true, 'error' => '', 'batch_id' => (int)$existing, 'reused' => true];
        }
        $rows = ob_validate_all($input);
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $pdo->prepare('INSERT INTO onboarding_batches (source, content_sha256, filename, row_count, blueprint_id, summary_json, created_by_user_id, created_by_username)
                           VALUES (?,?,?,?,?,?,?,?)')
                ->execute([$source, $hash, $filename !== null ? mb_substr($filename, 0, 255) : null, count($rows), $blueprintId,
                           json_encode(ob_summarise($rows)), $userId, $_SESSION['username'] ?? audit_cli_username()]);
            $batchId = (int)$pdo->lastInsertId();
            foreach ($rows as $r) {
                ob_store_row($batchId, $r);
            }
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            error_log('OPNMGR: onboarding import failed: ' . $e->getMessage());
            return ['ok' => false, 'error' => 'Could not store the batch.', 'batch_id' => 0, 'reused' => false];
        }
        audit_log('onboarding.import', ['object_type' => 'onboarding_batch', 'object_id' => (string)$batchId,
            'message' => sprintf('Onboarding batch #%d imported (%s, %d rows)', $batchId, $source, count($rows)),
            'metadata' => ['summary' => ob_summarise($rows)]]);
        return ['ok' => true, 'error' => '', 'batch_id' => $batchId, 'reused' => false];
    }

    /** @param array<int, array<string,string>> $input */
    function ob_validate_all(array $input): array {
        $ctx = ob_context();
        $rows = [];
        foreach ($input as $line => $fields) {
            $rows[] = ob_validate_row((int)$line, $fields, $ctx);
        }
        return ob_cross_check($rows);
    }

    function ob_content_hash(string $source, array $input): string {
        $norm = [];
        foreach ($input as $fields) {
            ksort($fields);
            $norm[] = array_map(fn($v) => trim((string)$v), $fields);
        }
        return hash('sha256', $source . "\n" . json_encode($norm, JSON_UNESCAPED_UNICODE));
    }

    function ob_summarise(array $rows): array {
        $by = array_count_values(array_map(fn($r) => (string)$r['status'], $rows));
        ksort($by);
        return ['rows' => count($rows), 'by_status' => $by];
    }

    function ob_store_row(int $batchId, array $r): void {
        db()->prepare('INSERT INTO onboarding_rows (batch_id, line_no, input_json, customer_name, customer_id, site_name, site_id, firewall_id,
                       identity, group_id, timezone, lan_subnet, circuit_json, status, messages_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$batchId, $r['line'], json_encode($r['input'], JSON_UNESCAPED_UNICODE), $r['customer_name'], $r['customer_id'],
                       $r['site_name'], $r['site_id'], $r['firewall_id'], $r['identity'], $r['group_id'], $r['timezone'], $r['lan_subnet'],
                       $r['circuit'] ? json_encode($r['circuit'], JSON_UNESCAPED_UNICODE) : null, $r['status'],
                       json_encode($r['messages'], JSON_UNESCAPED_UNICODE)]);
    }

    /**
     * Input rows for the "existing inventory" source: firewalls that belong to no customer, all mapped to one
     * customer, site, time zone and optional device group.
     *
     * @param int[] $firewallIds
     * @return array<int, array<string,string>>
     */
    function ob_inventory_input(array $firewallIds, array $post): array {
        $ids = array_values(array_unique(array_filter(array_map(fn($v) => is_scalar($v) && ctype_digit((string)$v) ? (int)$v : 0, $firewallIds))));
        sort($ids);
        $out = [];
        foreach (array_slice($ids, 0, OB_CSV_MAX_ROWS) as $n => $id) {
            $out[$n + 1] = ['customer' => trim((string)($post['customer'] ?? '')), 'site' => trim((string)($post['site'] ?? '')),
                            'firewall_id' => (string)$id, 'timezone' => trim((string)($post['timezone'] ?? '')),
                            'group' => trim((string)($post['group'] ?? ''))];
        }
        return $out;
    }

    /** Firewalls that belong to no customer yet (unrestricted staff only: scoped staff cannot see them). */
    function ob_unassigned_firewalls(): array {
        if (scope_customer_ids() !== null) {
            return [];
        }
        return db()->query('SELECT id, hostname, hardware_id, platform_family, agent_version, last_checkin FROM firewalls
                             WHERE customer_id IS NULL AND agent_disabled_at IS NULL ORDER BY hostname LIMIT 500')->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('ob_batch_get')) {
    /**
     * A batch the current user may see, or null (missing and out of scope look the same). Unrestricted staff see every
     * batch. A scoped user sees a batch only when every row names a customer in their scope (a row for a customer that
     * does not exist yet makes the batch unrestricted-only).
     */
    function ob_batch_get(int $id): ?array {
        $s = db()->prepare('SELECT * FROM onboarding_batches WHERE id = ?');
        $s->execute([$id]);
        $b = $s->fetch(PDO::FETCH_ASSOC);
        if (!$b) {
            return null;
        }
        return ob_batch_visible($id) ? $b : null;
    }

    function ob_batch_visible(int $id): bool {
        if (scope_customer_ids() === null) {
            return true;
        }
        $s = db()->prepare('SELECT DISTINCT customer_id FROM onboarding_rows WHERE batch_id = ?');
        $s->execute([$id]);
        foreach ($s->fetchAll(PDO::FETCH_COLUMN) as $cid) {
            if ($cid === null || !scope_can_customer((int)$cid)) {
                return false;
            }
        }
        return true;
    }

    /** Batches the current user may see, newest first. */
    function ob_batch_list(int $limit = 50): array {
        $rows = db()->query('SELECT * FROM onboarding_batches ORDER BY id DESC LIMIT 500')->fetchAll(PDO::FETCH_ASSOC);
        $out = [];
        foreach ($rows as $b) {
            if (count($out) < $limit && ob_batch_visible((int)$b['id'])) {
                $out[] = $b;
            }
        }
        return $out;
    }

    function ob_batch_rows(int $batchId): array {
        $s = db()->prepare('SELECT * FROM onboarding_rows WHERE batch_id = ? ORDER BY line_no, id');
        $s->execute([$batchId]);
        $rows = $s->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) {
            $r['input'] = json_decode((string)$r['input_json'], true) ?: [];
            $r['messages'] = json_decode((string)$r['messages_json'], true) ?: [];
            $r['circuit'] = json_decode((string)$r['circuit_json'], true) ?: [];
            $r['baseline'] = json_decode((string)$r['baseline_json'], true) ?: null;
        }
        return $rows;
    }
}
