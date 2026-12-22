<?php
/**
 * Customer directory (customer-directory/1, Agit8or Connect catalog 0.4.0): import companies from ClientSt0r (the
 * hub) into OPNManager's customers table, or offer selected customers to it.
 *
 * Exporting: GET /connect/v1/customer-directory returns only the customers an administrator selected for that
 * connection (none by default, at most 500), and only with the negotiated extension and the live customers:discover
 * grant. Identifiers ("cust-<id>") and display names only: no contacts, notes, credentials or anything else.
 *
 * Importing: the hub's selection is fetched with a DPoP-bound token, compared with stable links through the SDK
 * (Agit8or\Connect\Directory::preview) and applied one administrator decision at a time (applyCustomer) inside a
 * transaction that locks the connection, re-reads the link and writes the company, the link and the audit entry
 * together. Names never decide anything on their own: matching names are shown as possible matches and every row
 * starts at Skip. A customer created or linked here gets no operational access: tenant grants (which customers'
 * alerts and tickets travel) remain a separate decision on Connected Applications.
 *
 * Ongoing: manual or scheduled previews (counts only; nothing is applied without an administrator). Per link the
 * name authority is the hub (its renames are proposed) or this installation (its name is kept and it may be
 * offered back). A company imported from the hub is never offered back to it (no loops), deletions and merges are
 * never propagated, and a customer missing from the hub's directory is only reported.
 *
 * @since 3.138.0
 */

require_once __DIR__ . '/pairing.php';
require_once __DIR__ . '/mapping.php';

use Agit8or\Connect\{ConnectError, Directory, Json, Tokens};

const CONNECT_DIRECTORY_EXTENSION = 'customer-directory';
const CONNECT_DIRECTORY_SCOPE = 'customers:discover';
const CONNECT_DIRECTORY_PATH = '/customer-directory';
const CONNECT_DIRECTORY_MAX = 500;

if (!function_exists('connect_directory_negotiated')) {
    /** @return array<string,int> negotiated extensions of a connection */
    function connect_directory_extensions(array $c): array
    {
        $n = json_decode((string)($c['negotiated_extensions'] ?? '{}'), true);
        return is_array($n) ? $n : [];
    }

    function connect_directory_negotiated(array $c): bool
    {
        return (connect_directory_extensions($c)[CONNECT_DIRECTORY_EXTENSION] ?? null) === 1;
    }

    /** OPNManager serves one MSP: the operator is this installation. */
    function connect_directory_owner(): string
    {
        return connect_installation_id();
    }

    function connect_directory_run(int $connId, string $kind, array $counts, ?string $error, ?string $actor): void
    {
        db()->prepare('INSERT INTO connect_directory_runs (connection_id, kind, counts, error, actor) VALUES (?, ?, ?, ?, ?)')
            ->execute([$connId, $kind, json_encode($counts ?: new stdClass()), $error !== null ? mb_substr($error, 0, 255) : null, $actor]);
    }

    /** A display name the contract accepts: 1-200 characters, no control characters, not only spaces. */
    function connect_directory_label(string $name, int $customerId): string
    {
        $s = trim((string)preg_replace('/[\x00-\x1f\x7f]+/u', ' ', $name), ' ');
        $s = mb_substr($s, 0, 200);
        return $s === '' ? "Customer {$customerId}" : $s;
    }

    // --- exporting (the hub reads our selection) -------------------------------------------------------------

    /** @return list<array{id:string,label:string}> the explicit selection for this connection, active customers only */
    function connect_directory_export_rows(int $connId): array
    {
        $s = db()->prepare('SELECT cu.id, cu.name FROM connect_directory_exports e JOIN customers cu ON cu.id = e.customer_id
                            LEFT JOIN connect_directory_links l ON l.connection_id = e.connection_id AND l.customer_id = e.customer_id
                            WHERE e.connection_id = ? AND cu.is_active = 1 AND (l.id IS NULL OR l.authority = "local")
                            ORDER BY cu.id LIMIT ' . CONNECT_DIRECTORY_MAX);
        $s->execute([$connId]);
        return array_map(fn($r) => ['id' => connect_tenant_id((int)$r['id']), 'label' => connect_directory_label((string)$r['name'], (int)$r['id'])],
            $s->fetchAll(PDO::FETCH_ASSOC));
    }

    /** GET /connect/v1/customer-directory. */
    function connect_handle_customer_directory(array $req): array
    {
        [$c, $claims] = connect_authenticate($req, CONNECT_API . CONNECT_DIRECTORY_PATH);
        connect_rate_limit('dir-' . $c['id'], (string)$req['ip'], 30);
        $rows = connect_directory_export_rows((int)$c['id']);
        $out = Directory::directory(connect_directory_extensions($c), $claims['scopes'], $rows);
        connect_directory_run((int)$c['id'], 'export', ['customers' => count($out['customers'])], null, null);
        connect_update((int)$c['id'], ['last_success_at' => date('Y-m-d H:i:s')]);
        return [200, ['Cache-Control' => 'no-store'], $out];
    }

    /**
     * Replace the export selection ("Populate ClientSt0r"). Customers linked from this hub with the hub as name
     * authority are refused: offering a company back to the installation it came from would loop.
     *
     * @param int[] $customerIds
     * @return int how many are selected
     */
    function connect_directory_set_exports(int $connId, array $customerIds, string $actor): int
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $customerIds), fn($i) => $i > 0)));
        if (count($ids) > CONNECT_DIRECTORY_MAX) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'at most ' . CONNECT_DIRECTORY_MAX . ' customers can be offered on one connection');
        }
        $c = connect_connection($connId);
        if (!$c || !connect_directory_negotiated($c)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'this connection did not negotiate customer-directory/1', 400);
        }
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $pdo->prepare('SELECT id FROM connect_connections WHERE id = ? FOR UPDATE')->execute([$connId]);
            if ($ids) {
                $in = implode(',', array_fill(0, count($ids), '?'));
                $q = $pdo->prepare("SELECT cu.id FROM customers cu LEFT JOIN connect_directory_links l ON l.connection_id = ? AND l.customer_id = cu.id
                                    WHERE cu.id IN ({$in}) AND cu.is_active = 1 AND (l.id IS NULL OR l.authority = 'local')");
                $q->execute(array_merge([$connId], $ids));
                $ok = array_map('intval', $q->fetchAll(PDO::FETCH_COLUMN));
                if (count($ok) !== count($ids)) {
                    throw new ConnectError(ConnectError::INVALID_REQUEST, (count($ids) - count($ok)) . ' selected customer(s) are inactive, unknown, or were imported from this'
                        . ' hub with the hub as name authority (offering them back would loop)');
                }
            }
            $pdo->prepare('DELETE FROM connect_directory_exports WHERE connection_id = ?')->execute([$connId]);
            $ins = $pdo->prepare('INSERT INTO connect_directory_exports (connection_id, customer_id, selected_by) VALUES (?, ?, ?)');
            foreach ($ids as $id) {
                $ins->execute([$connId, $id, $actor]);
            }
            $pdo->prepare('INSERT INTO connect_mapping_history (connection_id, action, detail, actor) VALUES (?, "directory_export", ?, ?)')
                ->execute([$connId, count($ids) . ' customer(s) offered in the customer directory', $actor]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
        connect_audit('connect.directory.export_selection', $connId, "Customer directory selection set by {$actor}", ['count' => count($ids)]);
        return count($ids);
    }

    /** @return int[] customer ids currently offered */
    function connect_directory_exports(int $connId): array
    {
        $s = db()->prepare('SELECT customer_id FROM connect_directory_exports WHERE connection_id = ?');
        $s->execute([$connId]);
        return array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN));
    }

    // --- importing (we read the hub's selection) -------------------------------------------------------------

    /** The trusted binding for the SDK, built only from our own connection record. */
    function connect_directory_binding(array $c, array $scopes): array
    {
        return ['active' => $c['state'] === 'active', 'owner_id' => connect_directory_owner(), 'connection_id' => (string)$c['uuid'],
                'peer_installation' => (string)$c['peer_installation_id'], 'negotiated' => connect_directory_extensions($c), 'scopes' => $scopes];
    }

    /**
     * Fetch the hub's directory for us: verified HTTPS to the paired origin, no redirects, DPoP-bound token that must
     * carry customers:discover. @return array{0:array, 1:string[]} [response, token scopes]
     */
    function connect_directory_fetch(array $c): array
    {
        if ($c['state'] !== 'active') {
            throw new ConnectError(ConnectError::CONNECTION_INACTIVE, 'the connection is not active (suspended or revoked connections are paused)', 403);
        }
        connect_require_allowed_peer((string)$c['peer_app_type']);
        if (!connect_directory_negotiated($c)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'this connection did not negotiate customer-directory/1 (run Test connection after the hub supports it)', 400);
        }
        $tok = connect_obtain_token($c);
        if (!in_array(CONNECT_DIRECTORY_SCOPE, $tok['scopes'], true)) {
            throw new ConnectError(ConnectError::INSUFFICIENT_SCOPE, 'the hub has not granted ' . CONNECT_DIRECTORY_SCOPE . ' to this connection', 403);
        }
        $endpoints = Json::members(Json::decode($c['peer_endpoints'] ?: '{}')) ?? [];
        $url = rtrim((string)($endpoints['api_base'] ?? ''), '/') . CONNECT_DIRECTORY_PATH;
        if (!str_starts_with($url, 'https://') || connect_origin($url) !== $c['peer_origin']) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'the hub advertises no api_base on its paired origin', 400);
        }
        $proof = Tokens::buildDpopProof(connect_local_key((int)$c['id']), 'GET', $url, accessToken: $tok['token']);
        $resp = connect_http('GET', $url, ["Authorization: DPoP {$tok['token']}", "DPoP: {$proof}", 'Accept: application/json'], null, (bool)$c['private_network']);
        if ($resp['status'] !== 200) {
            $body = json_decode($resp['body'], true);
            $code = is_array($body) ? ($body['error']['code'] ?? null) : null;
            throw new ConnectError(is_string($code) ? $code : ConnectError::TRANSPORT,
                'customer directory request failed: ' . (is_string($code) ? $code : ($resp['error'] ?: "HTTP {$resp['status']}")), 502);
        }
        $body = json_decode($resp['body'], true);
        if (!is_array($body)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'the hub returned an invalid customer directory', 502);
        }
        return [$body, $tok['scopes']];
    }

    /** lookup(key) for the SDK: null, or exactly local_id, local_label, last_label. $lock re-reads under FOR UPDATE. */
    function connect_directory_lookup(int $connId, bool $lock = false): callable
    {
        return function (string $key) use ($connId, $lock): ?array {
            $s = db()->prepare('SELECT l.customer_id, l.last_label, cu.name FROM connect_directory_links l JOIN customers cu ON cu.id = l.customer_id
                                WHERE l.link_key = ? AND l.connection_id = ?' . ($lock ? ' FOR UPDATE' : ''));
            $s->execute([$key, $connId]);
            $r = $s->fetch(PDO::FETCH_ASSOC);
            return $r ? ['local_id' => (string)$r['customer_id'], 'local_label' => (string)$r['name'], 'last_label' => (string)$r['last_label']] : null;
        };
    }

    /** @return array<string, array> links of a connection keyed by link_key */
    function connect_directory_links(int $connId): array
    {
        $s = db()->prepare('SELECT l.*, cu.name AS customer_name FROM connect_directory_links l LEFT JOIN customers cu ON cu.id = l.customer_id
                            WHERE l.connection_id = ? ORDER BY l.id');
        $s->execute([$connId]);
        $out = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $out[$r['link_key']] = $r;
        }
        return $out;
    }

    /**
     * Preview: the hub's current selection against our links. Rows carry the SDK's action (new, unchanged, rename,
     * conflict) and review digest, plus possible local matches by name (information only) and the link's authority.
     * Nothing is written except counts and freshness.
     *
     * @return array{rows:list<array>, missing:list<array>, counts:array<string,int>, fetched_at:int}
     */
    function connect_directory_preview(array $c, string $kind = 'preview', ?string $actor = null): array
    {
        $connId = (int)$c['id'];
        try {
            [$resp, $scopes] = connect_directory_fetch($c);
            $plan = Directory::preview(connect_directory_binding($c, $scopes), $resp, connect_directory_lookup($connId));
        } catch (Throwable $e) {
            connect_directory_run($connId, $kind, [], $e->getMessage(), $actor);
            throw $e;
        }
        $links = connect_directory_links($connId);
        $customers = db()->query('SELECT id, name FROM customers WHERE is_active = 1')->fetchAll(PDO::FETCH_KEY_PAIR);
        $linkedHere = array_flip(array_map(fn($l) => (int)$l['customer_id'], $links));
        $byExact = $byNorm = [];
        foreach ($customers as $id => $name) {
            $byExact[mb_strtolower(trim((string)$name))][] = (int)$id;
            $n = connect_normalise_name((string)$name);
            if ($n !== '') {
                $byNorm[$n][] = (int)$id;
            }
        }
        $counts = ['new' => 0, 'unchanged' => 0, 'rename' => 0, 'conflict' => 0, 'local_authority' => 0];
        $seen = [];
        foreach ($plan as &$row) {
            $link = $links[$row['key']] ?? null;
            $row['link'] = $link ? ['id' => (int)$link['id'], 'authority' => $link['authority'], 'origin' => $link['origin'],
                                    'last_synced_at' => $link['last_synced_at'], 'last_label' => $link['last_label']] : null;
            $row['effective'] = ($link && $link['authority'] === 'local' && in_array($row['action'], ['rename', 'conflict'], true)) ? 'local_authority' : $row['action'];
            $row['matches'] = [];
            if ($row['action'] === 'new') {
                foreach ([['exact', $byExact[mb_strtolower(trim($row['label']))] ?? []], ['similar', $byNorm[connect_normalise_name($row['label'])] ?? []]] as [$conf, $ids]) {
                    foreach ($ids as $id) {
                        if (!isset($linkedHere[$id]) && !isset($row['matches'][$id])) {
                            $row['matches'][$id] = ['customer_id' => $id, 'name' => (string)$customers[$id], 'confidence' => $conf];
                        }
                    }
                }
                $row['matches'] = array_values($row['matches']);
                $row['name_taken'] = isset($byExact[mb_strtolower(trim($row['label']))]);
            }
            $counts[$row['effective']]++;
            $seen[$row['key']] = true;
        }
        unset($row);
        $missing = array_values(array_filter($links, fn($l) => !isset($seen[$l['link_key']])));
        $counts['missing'] = count($missing);
        if ($seen) {
            $keys = array_keys($seen);
            db()->prepare('UPDATE connect_directory_links SET last_seen_at = NOW() WHERE connection_id = ? AND link_key IN ('
                . implode(',', array_fill(0, count($keys), '?')) . ')')->execute(array_merge([$connId], $keys));
        }
        connect_directory_run($connId, $kind, $counts, null, $actor);
        connect_update($connId, ['directory_last_preview_at' => date('Y-m-d H:i:s')]);
        return ['rows' => $plan, 'missing' => $missing, 'counts' => $counts, 'fetched_at' => time()];
    }

    /** A unique-key violation means another import (or a retry) got there first: refresh, never duplicate. */
    function connect_directory_is_duplicate(Throwable $e): bool
    {
        return $e instanceof PDOException && (string)$e->getCode() === '23000';
    }

    /**
     * The write callback for Directory::applyCustomer: runs inside the caller's transaction with the connection
     * row and the link locked. Creates or links the company, writes the link and the audit entry. Never grants.
     */
    function connect_directory_writer(array $c, string $actor): callable
    {
        $connId = (int)$c['id'];
        return function (string $action, array $row, ?string $target) use ($c, $connId, $actor): void {
            $pdo = db();
            $now = date('Y-m-d H:i:s');
            if ($action === 'rename') {
                $s = $pdo->prepare('SELECT authority FROM connect_directory_links WHERE link_key = ? AND connection_id = ? FOR UPDATE');
                $s->execute([$row['key'], $connId]);
                if ($s->fetchColumn() !== 'hub') {
                    throw new ConnectError('conflict', 'OPNManager is the name authority for this customer; its name is kept', 409);
                }
                $pdo->prepare('UPDATE customers SET name = ? WHERE id = ?')->execute([$row['label'], (int)$target]);
                $pdo->prepare('UPDATE connect_directory_links SET last_label = ?, last_synced_at = ? WHERE link_key = ? AND connection_id = ?')
                    ->execute([$row['label'], $now, $row['key'], $connId]);
                $detail = "customer #{$target} renamed from the hub's {$row['id']}";
            } else {
                // A link left behind by a deleted customer is replaced, never reused for another company.
                $pdo->prepare('DELETE l FROM connect_directory_links l LEFT JOIN customers cu ON cu.id = l.customer_id
                               WHERE l.link_key = ? AND cu.id IS NULL')->execute([$row['key']]);
                if ($action === 'create') {
                    $s = $pdo->prepare('SELECT COUNT(*) FROM customers WHERE name = ?');
                    $s->execute([$row['label']]);
                    if ((int)$s->fetchColumn() > 0) {
                        throw new ConnectError('conflict', 'a customer with this name already exists here; link it if it is the same company, otherwise skip (companies are never merged by name)', 409);
                    }
                    $pdo->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$row['label']]);
                    $cid = (int)$pdo->lastInsertId();
                    $lastLabel = $row['label'];
                } else {   // link: an existing, active customer not yet linked on this connection
                    $s = $pdo->prepare('SELECT name FROM customers WHERE id = ? AND is_active = 1 FOR UPDATE');
                    $s->execute([(int)$target]);
                    $name = $s->fetchColumn();
                    if ($name === false) {
                        throw new ConnectError('conflict', 'that customer no longer exists or is inactive', 409);
                    }
                    $cid = (int)$target;
                    $lastLabel = mb_substr((string)$name, 0, 200);   // linking keeps our name; a different hub name is then proposed as a rename
                }
                $pdo->prepare('INSERT INTO connect_directory_links (link_key, connection_id, owner_id, peer_installation_id, remote_id, customer_id,
                                   last_label, authority, origin, created_by, last_synced_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, "hub", ?, ?, ?, ?)')
                    ->execute([$row['key'], $connId, connect_directory_owner(), (string)$c['peer_installation_id'], $row['id'], $cid, $lastLabel,
                               $action === 'create' ? 'import' : 'link', $actor, $now, $now]);
                // Never offered back to the hub it came from (no loops).
                $pdo->prepare('DELETE FROM connect_directory_exports WHERE connection_id = ? AND customer_id = ?')->execute([$connId, $cid]);
                $detail = $action === 'create' ? "customer #{$cid} created from the hub's {$row['id']}" : "customer #{$cid} linked to the hub's {$row['id']}";
                $target = (string)$cid;
            }
            $pdo->prepare('INSERT INTO connect_mapping_history (connection_id, customer_id, action, detail, actor) VALUES (?, ?, ?, ?, ?)')
                ->execute([$connId, (int)$target, 'directory_' . $action, mb_substr($detail, 0, 500), $actor]);
        };
    }

    /**
     * Apply reviewed decisions. Each one: fresh selection from the hub, then its own transaction that locks the
     * connection, re-reads the link and runs the SDK's applyCustomer (which re-checks the review digest). A stale
     * decision, a concurrent insert or a name clash rolls that decision back and is reported as a conflict.
     * Imports on one connection are serialised with a named lock.
     *
     * @param list<array{review:string, action:string, local_id?:string|int|null}> $decisions
     * @return array{results:list<array{review:string, outcome:string, message:string}>, counts:array<string,int>}
     */
    function connect_directory_apply(int $connId, array $decisions, string $actor): array
    {
        $pdo = db();
        $lockName = 'opnmgr_connect_directory_' . $connId;
        $got = $pdo->query('SELECT GET_LOCK(' . $pdo->quote($lockName) . ', 10)')->fetchColumn();
        if ((string)$got !== '1') {
            throw new ConnectError('conflict', 'another customer import on this connection is running; try again', 409);
        }
        $results = [];
        $counts = ['applied' => 0, 'skipped' => 0, 'conflict' => 0];
        try {
            $c = connect_connection($connId);
            if (!$c) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, 'unknown connection', 404);
            }
            [$resp, $scopes] = connect_directory_fetch($c);   // re-fetched before commit: the hub's selection may have changed
            $write = connect_directory_writer($c, $actor);
            foreach ($decisions as $d) {
                $review = (string)($d['review'] ?? '');
                $action = (string)($d['action'] ?? 'skip');
                if (!in_array($action, ['create', 'link', 'rename', 'skip', 'keep_local', 'use_remote'], true)) {
                    $results[] = ['review' => $review, 'outcome' => 'conflict', 'message' => 'unknown action'];
                    $counts['conflict']++;
                    continue;
                }
                $pdo->beginTransaction();
                try {
                    $lock = $pdo->prepare('SELECT state, peer_app_type FROM connect_connections WHERE id = ? FOR UPDATE');
                    $lock->execute([$connId]);
                    $live = $lock->fetch(PDO::FETCH_ASSOC);
                    if (!$live || $live['state'] !== 'active') {
                        throw new ConnectError(ConnectError::CONNECTION_INACTIVE, 'the connection was suspended or revoked', 403);
                    }
                    $binding = connect_directory_binding(['state' => $live['state']] + $c, $scopes);
                    if (in_array($action, ['keep_local', 'use_remote'], true)) {
                        $outcome = connect_directory_resolve($c, $binding, $resp, $review, $action, $actor);
                    } else {
                        $decision = ['review' => $review, 'action' => $action];
                        if ($action === 'link') {
                            $decision['local_id'] = (string)($d['local_id'] ?? '');
                        }
                        $outcome = Directory::applyCustomer($binding, $resp, connect_directory_lookup($connId, true), $decision, $write);
                    }
                    $pdo->commit();
                    $results[] = ['review' => $review, 'outcome' => $outcome, 'message' => ''];
                    $counts[$outcome === 'skipped' ? 'skipped' : 'applied']++;
                } catch (Throwable $e) {
                    $pdo->rollBack();
                    if (!$e instanceof ConnectError && !connect_directory_is_duplicate($e)) {
                        throw $e;
                    }
                    $msg = connect_directory_is_duplicate($e) ? 'already imported or linked by another administrator; refresh the preview' : $e->getMessage();
                    $results[] = ['review' => $review, 'outcome' => 'conflict', 'message' => $msg];
                    $counts['conflict']++;
                }
            }
        } finally {
            $pdo->query('SELECT RELEASE_LOCK(' . $pdo->quote($lockName) . ')');
        }
        connect_directory_run($connId, 'commit', $counts, null, $actor);
        connect_audit('connect.directory.applied', $connId, "Customer directory decisions applied by {$actor}", $counts);
        return ['results' => $results, 'counts' => $counts];
    }

    /**
     * Resolve a rename or conflict row (inside the caller's transaction): keep_local makes OPNManager the name
     * authority for that customer; use_remote takes the hub's name. The review digest must match a fresh preview.
     */
    function connect_directory_resolve(array $c, array $binding, array $resp, string $review, string $action, string $actor): string
    {
        $connId = (int)$c['id'];
        foreach (Directory::preview($binding, $resp, connect_directory_lookup($connId, true)) as $row) {
            if ($row['review'] !== $review || !in_array($row['action'], ['rename', 'conflict'], true)) {
                continue;
            }
            $now = date('Y-m-d H:i:s');
            if ($action === 'keep_local') {
                db()->prepare('UPDATE connect_directory_links SET authority = "local", last_label = ?, last_synced_at = ? WHERE link_key = ? AND connection_id = ?')
                    ->execute([$row['label'], $now, $row['key'], $connId]);
                $detail = "customer #{$row['local_id']} keeps its name (OPNManager is the authority) against the hub's {$row['id']}";
            } else {
                db()->prepare('UPDATE customers SET name = ? WHERE id = ?')->execute([$row['label'], (int)$row['local_id']]);
                db()->prepare('UPDATE connect_directory_links SET authority = "hub", last_label = ?, last_synced_at = ? WHERE link_key = ? AND connection_id = ?')
                    ->execute([$row['label'], $now, $row['key'], $connId]);
                $detail = "customer #{$row['local_id']} takes the name of the hub's {$row['id']}";
            }
            db()->prepare('INSERT INTO connect_mapping_history (connection_id, customer_id, action, detail, actor) VALUES (?, ?, ?, ?, ?)')
                ->execute([$connId, (int)$row['local_id'], 'directory_' . $action, mb_substr($detail, 0, 500), $actor]);
            return 'applied';
        }
        throw new ConnectError('conflict', 'refresh customer preview', 409);
    }

    /** Change who owns a linked customer's name. 'local' also allows offering it back to the hub (reverse sync). */
    function connect_directory_set_authority(int $connId, int $linkId, string $authority, string $actor): void
    {
        if (!in_array($authority, ['hub', 'local'], true)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'authority is hub or local');
        }
        $pdo = db();
        $pdo->beginTransaction();
        try {
            $s = $pdo->prepare('SELECT customer_id FROM connect_directory_links WHERE id = ? AND connection_id = ? FOR UPDATE');
            $s->execute([$linkId, $connId]);
            $cid = $s->fetchColumn();
            if ($cid === false) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, 'unknown link', 404);
            }
            $pdo->prepare('UPDATE connect_directory_links SET authority = ? WHERE id = ?')->execute([$authority, $linkId]);
            if ($authority === 'hub') {
                $pdo->prepare('DELETE FROM connect_directory_exports WHERE connection_id = ? AND customer_id = ?')->execute([$connId, (int)$cid]);
            }
            $pdo->prepare('INSERT INTO connect_mapping_history (connection_id, customer_id, action, detail, actor) VALUES (?, ?, "directory_authority", ?, ?)')
                ->execute([$connId, (int)$cid, "name authority set to {$authority}", $actor]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }

    /** Remove a link. The customer, its sites and firewalls stay; tenant grants are untouched. */
    function connect_directory_unlink(int $connId, int $linkId, string $actor): void
    {
        $s = db()->prepare('SELECT customer_id FROM connect_directory_links WHERE id = ? AND connection_id = ?');
        $s->execute([$linkId, $connId]);
        $cid = $s->fetchColumn();
        if ($cid === false) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'unknown link', 404);
        }
        db()->prepare('DELETE FROM connect_directory_links WHERE id = ?')->execute([$linkId]);
        db()->prepare('INSERT INTO connect_mapping_history (connection_id, customer_id, action, detail, actor) VALUES (?, ?, "directory_unlink", ?, ?)')
            ->execute([$connId, (int)$cid, 'customer unlinked from the hub (the customer is kept)', $actor]);
    }

    function connect_directory_set_schedule(int $connId, string $schedule, string $actor): void
    {
        if (!in_array($schedule, ['off', 'daily', 'weekly'], true)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'schedule is off, daily or weekly');
        }
        connect_update($connId, ['directory_schedule' => $schedule]);
        connect_audit('connect.directory.schedule', $connId, "Customer directory preview schedule set to {$schedule} by {$actor}");
    }

    /**
     * Scheduled previews (cron/connect_directory_preview.php): counts and freshness only, never applied. A failing
     * hub (offline, revoked, scope withdrawn) is recorded and retried at the next due time.
     *
     * @return array<int, string> connection id => outcome
     */
    function connect_directory_scheduled(?int $now = null): array
    {
        $now ??= time();
        $out = [];
        if (!connect_enabled() || connect_kill_switch()) {
            return $out;
        }
        $rows = db()->query("SELECT * FROM connect_connections WHERE state = 'active' AND directory_schedule <> 'off'")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $c) {
            $every = $c['directory_schedule'] === 'daily' ? 86400 : 604800;
            $last = $c['directory_last_preview_at'] ? strtotime((string)$c['directory_last_preview_at']) : 0;
            if ($last && $now - $last < $every - 300) {
                continue;
            }
            try {
                $p = connect_directory_preview($c, 'scheduled', 'schedule');
                $out[(int)$c['id']] = 'ok ' . json_encode($p['counts']);
            } catch (Throwable $e) {
                connect_update((int)$c['id'], ['directory_last_preview_at' => date('Y-m-d H:i:s', $now)]);
                $out[(int)$c['id']] = 'error: ' . mb_substr($e->getMessage(), 0, 200);
            }
        }
        return $out;
    }

    /** @return list<array> recent runs (counts only) */
    function connect_directory_recent_runs(int $connId, int $limit = 10): array
    {
        $s = db()->prepare('SELECT kind, counts, error, actor, created_at FROM connect_directory_runs WHERE connection_id = ? ORDER BY id DESC LIMIT ' . max(1, min(50, $limit)));
        $s->execute([$connId]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Health figures for a connection card (3.138.0): mappings, synchronised firewalls, directory links and conflicts
     * at the last preview, negotiated extensions and the peer certificate's remaining days.
     *
     * @return array{grants:int, firewalls:int, links:int, conflicts:int, extensions:string[], cert_days:?int}
     */
    function connect_health_summary(array $c): array
    {
        $id = (int)$c['id'];
        $one = function (string $sql) use ($id): int {
            $s = db()->prepare($sql);
            $s->execute([$id]);
            return (int)$s->fetchColumn();
        };
        $last = db()->prepare("SELECT counts FROM connect_directory_runs WHERE connection_id = ? AND kind IN ('preview','scheduled') AND error IS NULL ORDER BY id DESC LIMIT 1");
        $last->execute([$id]);
        $counts = json_decode((string)$last->fetchColumn(), true) ?: [];
        $exp = $c['peer_cert_expires_at'] ?? null;
        return [
            'grants' => $one("SELECT COUNT(*) FROM connect_tenant_grants WHERE connection_id = ? AND active = 1 AND direction = 'local'"),
            'firewalls' => $one("SELECT COUNT(DISTINCT firewall_id) FROM connect_sync_state WHERE connection_id = ? AND removed = 0 AND state_hash IS NOT NULL"),
            'links' => $one('SELECT COUNT(*) FROM connect_directory_links WHERE connection_id = ?'),
            'conflicts' => (int)($counts['conflict'] ?? 0),
            'extensions' => array_map(fn($k, $v) => "{$k}/{$v}", array_keys(connect_directory_extensions($c)), connect_directory_extensions($c)),
            'cert_days' => $exp ? (int)floor((strtotime((string)$exp) - time()) / 86400) : null,
        ];
    }

    /** After an identity-checked discovery (Test connection): adopt customer-directory/1 when both sides now support it. */
    function connect_directory_renegotiate(array $c, array $peerDocument): bool
    {
        $theirs = \Agit8or\Connect\QuickConnect::normalizeExtensions($peerDocument['extensions'] ?? null);
        $neg = connect_directory_extensions($c);
        if (($neg[CONNECT_DIRECTORY_EXTENSION] ?? null) === 1 || !in_array(1, $theirs[CONNECT_DIRECTORY_EXTENSION] ?? [], true)) {
            return false;
        }
        $neg[CONNECT_DIRECTORY_EXTENSION] = 1;
        connect_update((int)$c['id'], ['negotiated_extensions' => json_encode($neg)]);
        connect_audit('connect.directory.negotiated', (int)$c['id'], 'customer-directory/1 negotiated from the hub\'s verified discovery');
        return true;
    }
}
