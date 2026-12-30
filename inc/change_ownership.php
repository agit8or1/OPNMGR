<?php
/**
 * Configuration ownership: who or what made each difference from the approved baseline, and what staff decided
 * about it (docs/INCIDENT_TIMELINE_AND_CHANGE_OWNERSHIP.md).
 *
 * Three-way comparison, using the existing semantic diff (inc/config_drift.php):
 *
 *   approved baseline  ->  latest observed backup  ->  desired plan (a planned or approved policy deployment)
 *
 * Every difference between the baseline and the latest backup is classified:
 *
 *   planned             a succeeded policy deployment made exactly this change: its own read-back (pre-change backup
 *                       -> verification backup) contains the same path and value
 *   accepted_exception  an active, unexpired exception (owner, reason, expiry) covers the path
 *   local_emergency     staff recorded it as a local emergency change, with a reason
 *   unexpected          nothing explains it
 *   unresolved          the evidence cannot decide: a deployment set the same path to another value, or a deployment's
 *                       read-back is missing
 *
 * Actions never touch a firewall: a reviewed adoption makes the latest backup the baseline (recorded with the exact
 * differences reviewed, refused when the firewall changed since the page was shown); an exception is time-limited;
 * a revert is only ever a draft proposal that restores the selected paths to their baseline values while keeping
 * every other local edit, verified by re-diffing the proposed configuration. Nothing is queued.
 *
 * Concurrent ownership (another manager writing the same configuration: HA XMLRPC sync, a central management plugin)
 * is reported as "possible" with the evidence found; it is never asserted.
 *
 * A technician is never inferred for a local change: the only actor shown is the audit actor of a manager-made
 * change (the deployment's approver).
 *
 * @since 3.150.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/config_drift.php';
require_once __DIR__ . '/config_secrets.php';

if (!defined('OWN_CLASSES')) {
    define('OWN_CLASSES', [
        'planned'            => 'Planned (matches an approved deployment)',
        'local_emergency'    => 'Local emergency change',
        'accepted_exception' => 'Accepted exception',
        'unexpected'         => 'Unexpected',
        'unresolved'         => 'Unresolved',
    ]);
    define('OWN_EXCEPTION_MAX_DAYS', 180);
    define('OWN_DIFF_LIMIT', 400);
}

if (!function_exists('own_actor')) {
    /** @return array{0:?int, 1:string} */
    function own_actor(): array {
        $name = (string)($_SESSION['username'] ?? (function_exists('audit_cli_username') ? (audit_cli_username() ?? 'system') : 'system'));
        return [isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null, $name];
    }

    /** A difference's identity: a new change to the same path is a new difference. */
    function own_entry_hash(array $e): string {
        return hash('sha256', implode("\x1f", [(string)$e['path'], (string)$e['change'], (string)($e['from'] ?? "\0"), (string)($e['to'] ?? "\0")]));
    }

    /**
     * Every leaf difference between two configurations, over all changed sections.
     *
     * @return array{ok:bool, error:string, entries:array<int, array<string, mixed>>, truncated:bool}
     */
    function own_diff(string $aXml, string $bXml, int $limit = OWN_DIFF_LIMIT): array {
        $cmp = drift_compare($aXml, $bXml);
        if (!$cmp['ok']) {
            return ['ok' => false, 'error' => $cmp['error'], 'entries' => [], 'truncated' => false];
        }
        $out = [];
        $truncated = false;
        foreach (array_merge($cmp['modified'], $cmp['added'], $cmp['removed']) as $section) {
            $left = $limit - count($out);
            if ($left <= 0) {
                $truncated = true;
                break;
            }
            $part = drift_section_diff($aXml, $bXml, (string)$section, $left);
            $truncated = $truncated || count($part) >= $left;
            foreach ($part as $e) {
                $e['hash'] = own_entry_hash($e);
                $e['section'] = (string)$section;
                $out[] = $e;
            }
        }
        return ['ok' => true, 'error' => '', 'entries' => $out, 'truncated' => $truncated];
    }

    /** Canonical (noise-free) hash of a backup, cached per request. */
    function own_backup_hash(int $backupId): ?string {
        static $cache = [];
        if (!array_key_exists($backupId, $cache)) {
            $l = drift_load_backup_xml($backupId);
            $fp = $l['ok'] ? drift_fingerprint($l['xml']) : ['ok' => false];
            $cache[$backupId] = $fp['ok'] ? $fp['hash'] : null;
        }
        return $cache[$backupId];
    }

    function own_path_covers(string $prefix, string $path): bool {
        $prefix = trim($prefix, '/');
        return $prefix === '' || $path === $prefix || str_starts_with($path, $prefix . '/');
    }
}

if (!function_exists('own_deployment_evidence')) {
    /**
     * What each policy deployment applied to this firewall since $sinceTs actually changed, from its own pre-change
     * backup and read-back. A deployment whose read-back is missing is returned with complete = false.
     *
     * @return array<int, array{deployment_id:int, target_id:int, status:string, approved_by:?string, applied_at:?string, complete:bool, entries:array}>
     */
    function own_deployment_evidence(int $firewallId, int $sinceTs): array {
        $s = db()->prepare("SELECT t.id, t.deployment_id, t.status, t.pre_backup_id, t.verify_backup_id, t.approved_by, t.applied_at, t.ha_role
                              FROM policy_deployment_targets t
                             WHERE t.firewall_id = ? AND t.applied_at IS NOT NULL AND t.applied_at >= FROM_UNIXTIME(?)
                               AND t.status IN ('succeeded','failed','verifying','confirming','awaiting_peers','applying')
                             ORDER BY t.applied_at");
        $s->execute([$firewallId, $sinceTs]);
        $out = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $t) {
            $entries = [];
            $complete = false;
            if ($t['status'] === 'succeeded' && $t['pre_backup_id'] && $t['verify_backup_id']) {
                $pre = drift_load_backup_xml((int)$t['pre_backup_id']);
                $post = drift_load_backup_xml((int)$t['verify_backup_id']);
                if ($pre['ok'] && $post['ok']) {
                    $d = own_diff($pre['xml'], $post['xml']);
                    $complete = $d['ok'] && !$d['truncated'];
                    $entries = $d['entries'];
                }
            }
            $out[] = ['deployment_id' => (int)$t['deployment_id'], 'target_id' => (int)$t['id'], 'status' => (string)$t['status'],
                      'approved_by' => $t['approved_by'], 'applied_at' => $t['applied_at'], 'complete' => $complete, 'entries' => $entries];
        }
        return $out;
    }
}

if (!function_exists('own_active_decisions')) {
    /** @return array<int, array<string, mixed>> active classifications and exceptions (expired exceptions included, flagged) */
    function own_active_decisions(int $firewallId): array {
        $s = db()->prepare("SELECT d.*, (d.expires_at IS NOT NULL AND d.expires_at <= NOW()) AS expired
                              FROM config_ownership_decisions d
                             WHERE d.firewall_id = ? AND d.status = 'active' AND d.action IN ('classify','exception')
                             ORDER BY d.id DESC");
        $s->execute([$firewallId]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('own_classify_entry')) {
    /**
     * Classify one baseline -> observed difference.
     *
     * @return array{class:string, why:string, deployment_id:?int, actor:?string, decision_id:?int}
     */
    function own_classify_entry(array $e, array $deployments, array $decisions): array {
        $r = fn(string $c, string $why, ?int $dep = null, ?string $actor = null, ?int $dec = null)
            => ['class' => $c, 'why' => $why, 'deployment_id' => $dep, 'actor' => $actor, 'decision_id' => $dec];
        $conflict = null;
        foreach ($deployments as $d) {
            foreach ($d['entries'] as $x) {
                if ($x['path'] !== $e['path']) {
                    continue;
                }
                $same = $x['change'] === $e['change'] && (string)($x['to'] ?? '') === (string)($e['to'] ?? '')
                     && ($e['change'] !== 'removed' || (string)($x['from'] ?? '') === (string)($e['from'] ?? ''));
                if ($same) {
                    return $r('planned', sprintf('Deployment #%d made this change (read-back of %s)', $d['deployment_id'], (string)$d['applied_at']),
                              $d['deployment_id'], $d['approved_by'] ?: null);
                }
                $conflict ??= sprintf('Deployment #%d set %s to "%s"; the firewall now has "%s"', $d['deployment_id'], $e['path'],
                                      (string)($x['to'] ?? '(removed)'), (string)($e['to'] ?? '(removed)'));
            }
        }
        $expiredNote = '';
        foreach ($decisions as $dec) {
            if ($dec['action'] === 'exception' && own_path_covers((string)$dec['path'], (string)$e['path'])) {
                if ((int)$dec['expired'] === 1) {
                    $expiredNote = sprintf(' (exception #%d expired %s)', $dec['id'], $dec['expires_at']);
                    continue;
                }
                return $r('accepted_exception', sprintf('Exception #%d by %s until %s: %s', $dec['id'], $dec['owner'], $dec['expires_at'], $dec['reason']),
                          null, null, (int)$dec['id']);
            }
        }
        foreach ($decisions as $dec) {
            if ($dec['action'] === 'classify' && hash_equals((string)$dec['diff_hash'], (string)$e['hash'])) {
                return $r((string)$dec['classification'], sprintf('Classified by %s: %s', $dec['created_by_username'], $dec['reason']),
                          null, null, (int)$dec['id']);
            }
        }
        if ($conflict !== null) {
            return $r('unresolved', $conflict . $expiredNote);
        }
        foreach ($deployments as $d) {
            if (!$d['complete']) {
                return $r('unresolved', sprintf('Deployment #%d (%s) ran in this period and its read-back is missing or incomplete, so it cannot be ruled in or out',
                                                $d['deployment_id'], $d['status']) . $expiredNote);
            }
        }
        return $r('unexpected', 'No approved deployment, exception or recorded decision explains this change' . $expiredNote);
    }
}

if (!function_exists('own_concurrent_managers')) {
    /**
     * Signs that something other than OPNManager writes this configuration. Always "possible", with the evidence.
     *
     * @param array $fw firewalls row (carp_state, ha_peer_firewall_id)
     * @return array<int, array{manager:string, confidence:string, evidence:string[]}>
     */
    function own_concurrent_managers(string $xml, array $fw = []): array {
        $prev = libxml_use_internal_errors(true);
        $doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if ($doc === false) {
            return [];
        }
        $out = [];
        $sync = [];
        foreach ($doc->xpath('//synchronizetoip') ?: [] as $n) {
            if (trim((string)$n) !== '') {
                $sync[] = 'synchronizetoip = ' . trim((string)$n) . ' (' . $doc->getName() . ' HA sync settings)';
            }
        }
        if ($sync) {
            $out[] = ['manager' => 'HA configuration sync (XMLRPC) from this firewall to its peer', 'confidence' => 'possible',
                      'evidence' => array_merge($sync, ['The peer\'s configuration of the synchronised sections is written by this firewall, not only by OPNManager'])];
        }
        $state = strtoupper((string)($fw['carp_state'] ?? ''));
        if ($state === 'BACKUP' || !empty($fw['ha_peer_firewall_id'])) {
            $ev = [];
            if ($state === 'BACKUP') {
                $ev[] = 'CARP state reported by the agent: BACKUP';
            }
            if (!empty($fw['ha_peer_firewall_id'])) {
                $ev[] = 'Linked HA partner: firewall #' . (int)$fw['ha_peer_firewall_id'];
            }
            if (!$sync) {
                $ev[] = 'No sync target is configured here, so if this is the secondary its synchronised sections are written by the primary';
                $out[] = ['manager' => 'HA configuration sync (XMLRPC) from the peer', 'confidence' => 'possible', 'evidence' => $ev];
            }
        }
        $central = [];
        foreach ($doc->xpath('//*') ?: [] as $n) {
            $name = $n->getName();
            if (preg_match('/opncentral|centralmanage|central_manage/i', $name)) {
                $central[] = 'element <' . $name . '>';
            }
            if (count($central) >= 3) {
                break;
            }
        }
        foreach ($doc->xpath('//firmware/plugins') ?: [] as $p) {
            if (preg_match('/os-opncentral[^,\s]*/i', (string)$p, $m)) {
                $central[] = 'installed plugin ' . $m[0];
            }
        }
        if ($central) {
            $out[] = ['manager' => 'Central management plugin', 'confidence' => 'possible', 'evidence' => array_values(array_unique($central))];
        }
        foreach ($doc->xpath('/*/revision/description') ?: [] as $d) {
            $desc = trim((string)$d);
            if ($desc !== '' && preg_match('/xmlrpc|sync/i', $desc)) {
                $out[] = ['manager' => 'Configuration last saved by a sync', 'confidence' => 'possible',
                          'evidence' => ['Firewall-recorded save description: "' . mb_substr($desc, 0, 160) . '" (reported by the firewall, not verified)']];
            }
        }
        return $out;
    }
}

if (!function_exists('own_desired_plans')) {
    /**
     * The desired configuration of every planned or approved deployment target on this firewall, rendered from the
     * latest observed backup, with its differences from it and whether its base is stale.
     *
     * @return array<int, array<string, mixed>>
     */
    function own_desired_plans(array $fw, string $observedXml, int $observedBackupId): array {
        $s = db()->prepare("SELECT t.id, t.deployment_id, t.status, t.base_backup_id, d.revision_id, d.mode, d.status AS dep_status
                              FROM policy_deployment_targets t JOIN policy_deployments d ON d.id = t.deployment_id
                             WHERE t.firewall_id = ? AND t.status IN ('planned','approved','stale') AND d.status IN ('planned','approved')
                               AND t.ha_role <> 'secondary_verify' ORDER BY t.id DESC LIMIT 5");
        $s->execute([(int)$fw['id']]);
        $out = [];
        foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $t) {
            $row = ['target_id' => (int)$t['id'], 'deployment_id' => (int)$t['deployment_id'], 'status' => $t['status'],
                    'base_backup_id' => $t['base_backup_id'] !== null ? (int)$t['base_backup_id'] : null, 'stale' => false, 'entries' => [], 'error' => ''];
            if ($row['base_backup_id'] !== null && $row['base_backup_id'] !== $observedBackupId
                && own_backup_hash($row['base_backup_id']) !== own_backup_hash($observedBackupId)) {
                $row['stale'] = true;
            }
            try {
                require_once __DIR__ . '/policy/policy.php';
                $c = policy_context($fw, (int)$t['revision_id'], (string)$t['mode']);
                $plan = $c['ok'] ? policy_plan($observedXml, $c['ctx']) : null;
                if ($plan !== null && ($plan['xml'] ?? null) !== null) {
                    $d = own_diff($observedXml, (string)$plan['xml']);
                    $row['entries'] = $d['entries'];
                } else {
                    $row['error'] = $c['ok'] ? 'The plan does not render: ' . implode('; ', array_merge($plan['errors'] ?? [], $plan['blockers'] ?? []))
                                             : implode('; ', $c['errors']);
                }
            } catch (Throwable $e) {
                $row['error'] = 'The plan could not be rendered';
                error_log('OPNMGR: own_desired_plans: ' . $e->getMessage());
            }
            $out[] = $row;
        }
        return $out;
    }
}

if (!function_exists('own_analyse')) {
    /**
     * The three-way picture for one firewall. Caller checks customer scope first.
     *
     * @return array<string, mixed>
     */
    function own_analyse(int $firewallId): array {
        $out = ['ok' => false, 'error' => '', 'baseline' => null, 'observed' => null, 'items' => [], 'truncated' => false,
                'counts' => array_fill_keys(array_keys(OWN_CLASSES), 0), 'desired' => [], 'concurrent' => [], 'set_hash' => ''];
        $fw = db()->prepare('SELECT * FROM firewalls WHERE id = ?');
        $fw->execute([$firewallId]);
        $fwRow = $fw->fetch(PDO::FETCH_ASSOC);
        if (!$fwRow) {
            $out['error'] = 'Firewall not found';
            return $out;
        }
        $baseline = drift_get_baseline($firewallId);
        $latest = drift_latest_backup($firewallId);
        $out['baseline'] = $baseline;
        $out['observed'] = $latest;
        if ($baseline === null) {
            $out['error'] = 'No approved baseline is set for this firewall';
            return $out;
        }
        if ($latest === null) {
            $out['error'] = 'No readable configuration backup';
            return $out;
        }
        $b = drift_load_backup_xml((int)$baseline['backup_id']);
        $o = drift_load_backup_xml((int)$latest['id']);
        if (!$b['ok'] || !$o['ok']) {
            $out['error'] = $b['ok'] ? $o['error'] : 'Baseline backup: ' . $b['error'];
            return $out;
        }
        $diff = own_diff($b['xml'], $o['xml']);
        if (!$diff['ok']) {
            $out['error'] = $diff['error'];
            return $out;
        }
        $since = strtotime((string)($b['row']['uploaded_at'] ?: $b['row']['created_at'])) ?: 0;
        $deployments = own_deployment_evidence($firewallId, $since);
        $decisions = own_active_decisions($firewallId);
        $desired = own_desired_plans($fwRow, $o['xml'], (int)$latest['id']);
        $desiredPaths = [];
        foreach ($desired as $d) {
            foreach ($d['entries'] as $x) {
                $desiredPaths[$x['path']][] = $d['deployment_id'];
            }
        }
        foreach ($diff['entries'] as $e) {
            $c = own_classify_entry($e, $deployments, $decisions);
            $e += $c;
            $e['plan_touches'] = array_values(array_unique($desiredPaths[$e['path']] ?? []));
            $out['items'][] = $e;
            $out['counts'][$c['class']]++;
        }
        $out['truncated'] = $diff['truncated'];
        $out['desired'] = $desired;
        $out['deployments'] = $deployments;
        $out['concurrent'] = own_concurrent_managers($o['xml'], $fwRow);
        $out['set_hash'] = own_set_hash((int)$latest['id'], $out['items']);
        $out['ok'] = true;
        return $out;
    }

    /** What a reviewer saw: the observed backup and the exact differences. Adoption is refused if this changed. */
    function own_set_hash(int $observedBackupId, array $items): string {
        $h = array_map(fn($i) => $i['hash'], $items);
        sort($h);
        return hash('sha256', $observedBackupId . ':' . implode(',', $h));
    }
}

if (!function_exists('own_classify')) {
    /** Record a staff classification of one current difference (local emergency change, or unexpected). */
    function own_classify(int $firewallId, string $diffHash, string $class, string $reason): array {
        if (!in_array($class, ['local_emergency', 'unexpected'], true)) {
            return ['ok' => false, 'error' => 'Choose local emergency change or unexpected'];
        }
        $reason = trim($reason);
        if (mb_strlen($reason) < 5 || mb_strlen($reason) > 512) {
            return ['ok' => false, 'error' => 'Give a reason (5 to 512 characters)'];
        }
        $a = own_analyse($firewallId);
        $item = null;
        foreach ($a['items'] as $i) {
            if (hash_equals($i['hash'], $diffHash)) {
                $item = $i;
            }
        }
        if ($item === null) {
            return ['ok' => false, 'error' => 'That difference is no longer present; reload the page'];
        }
        [$uid, $uname] = own_actor();
        db()->prepare("UPDATE config_ownership_decisions SET status = 'superseded' WHERE firewall_id = ? AND action = 'classify' AND diff_hash = ? AND status = 'active'")
            ->execute([$firewallId, $diffHash]);
        db()->prepare("INSERT INTO config_ownership_decisions (firewall_id, action, classification, path, diff_hash, baseline_id, observed_backup_id, reason,
                                                               created_by_user_id, created_by_username)
                       VALUES (?, 'classify', ?, ?, ?, ?, ?, ?, ?, ?)")
            ->execute([$firewallId, $class, mb_substr((string)$item['path'], 0, 255), $diffHash, (int)$a['baseline']['id'], (int)$a['observed']['id'],
                       $reason, $uid, $uname]);
        audit_log('drift.ownership.classify', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => sprintf('Configuration difference at %s classified as %s', $item['path'], OWN_CLASSES[$class]),
            'metadata' => ['path' => $item['path'], 'diff_hash' => $diffHash, 'classification' => $class, 'reason' => $reason]]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('own_exception_add')) {
    /** A time-limited exception for a path (and everything under it). */
    function own_exception_add(int $firewallId, string $path, string $owner, string $reason, string $expires): array {
        $path = trim($path, " /");
        $owner = trim($owner);
        $reason = trim($reason);
        $exp = strtotime(trim($expires));
        if ($path === '' || strlen($path) > 255 || !preg_match('~^[A-Za-z0-9_.@:/-]+$~', $path)) {
            return ['ok' => false, 'error' => 'Give the configuration path the exception covers'];
        }
        if ($owner === '' || mb_strlen($owner) > 128) {
            return ['ok' => false, 'error' => 'Give an owner'];
        }
        if (mb_strlen($reason) < 5 || mb_strlen($reason) > 512) {
            return ['ok' => false, 'error' => 'Give a reason (5 to 512 characters)'];
        }
        if ($exp === false || $exp <= time()) {
            return ['ok' => false, 'error' => 'An exception needs an expiry in the future'];
        }
        if ($exp > time() + OWN_EXCEPTION_MAX_DAYS * 86400) {
            return ['ok' => false, 'error' => 'An exception can last at most ' . OWN_EXCEPTION_MAX_DAYS . ' days'];
        }
        $baseline = drift_get_baseline($firewallId);
        [$uid, $uname] = own_actor();
        db()->prepare("INSERT INTO config_ownership_decisions (firewall_id, action, classification, path, baseline_id, owner, reason, expires_at,
                                                               created_by_user_id, created_by_username)
                       VALUES (?, 'exception', 'accepted_exception', ?, ?, ?, ?, ?, ?, ?)")
            ->execute([$firewallId, $path, $baseline['id'] ?? null, $owner, $reason, date('Y-m-d H:i:s', $exp), $uid, $uname]);
        $id = (int)db()->lastInsertId();
        audit_log('drift.ownership.exception', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => sprintf('Configuration exception #%d for %s until %s (owner %s)', $id, $path, date('Y-m-d H:i', $exp), $owner),
            'metadata' => ['decision_id' => $id, 'path' => $path, 'owner' => $owner, 'reason' => $reason, 'expires_at' => date('Y-m-d H:i:s', $exp)]]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }

    function own_exception_revoke(int $firewallId, int $id): array {
        [, $uname] = own_actor();
        $s = db()->prepare("UPDATE config_ownership_decisions SET status = 'revoked', revoked_at = NOW(), revoked_by = ?
                             WHERE id = ? AND firewall_id = ? AND action = 'exception' AND status = 'active'");
        $s->execute([$uname, $id, $firewallId]);
        if ($s->rowCount() === 0) {
            return ['ok' => false, 'error' => 'Exception not found'];
        }
        audit_log('drift.ownership.exception_revoke', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => "Configuration exception #{$id} withdrawn"]);
        return ['ok' => true, 'error' => ''];
    }
}

if (!function_exists('own_adopt')) {
    /**
     * Reviewed adoption: the latest backup becomes the baseline. Refused unless the reviewer saw exactly the current
     * differences ($expectedSetHash from the page), so a change that arrives while the page is open is not adopted
     * unseen.
     */
    function own_adopt(int $firewallId, string $expectedSetHash, string $reason): array {
        $reason = trim($reason);
        if (mb_strlen($reason) < 5 || mb_strlen($reason) > 255) {
            return ['ok' => false, 'error' => 'Give a review note (5 to 255 characters)'];
        }
        $a = own_analyse($firewallId);
        if (!$a['ok']) {
            return ['ok' => false, 'error' => $a['error']];
        }
        if (!hash_equals($a['set_hash'], $expectedSetHash)) {
            return ['ok' => false, 'error' => 'The configuration changed since you reviewed it; review the differences again', 'stale' => true];
        }
        if (!$a['items']) {
            return ['ok' => false, 'error' => 'There is nothing to adopt: the latest configuration matches the baseline'];
        }
        $r = drift_set_baseline($firewallId, (int)$a['observed']['id'], 'Reviewed adoption: ' . $reason);
        if (!$r['ok']) {
            return ['ok' => false, 'error' => $r['error']];
        }
        $reviewed = array_map(fn($i) => ['path' => $i['path'], 'change' => $i['change'], 'class' => $i['class'], 'hash' => $i['hash']], $a['items']);
        [$uid, $uname] = own_actor();
        db()->prepare("INSERT INTO config_ownership_decisions (firewall_id, action, baseline_id, observed_backup_id, reason, detail_json,
                                                               created_by_user_id, created_by_username)
                       VALUES (?, 'adopt', ?, ?, ?, ?, ?, ?)")
            ->execute([$firewallId, $r['baseline_id'], (int)$a['observed']['id'], $reason, json_encode(['reviewed' => $reviewed, 'set_hash' => $a['set_hash'],
                       'previous_baseline_id' => (int)$a['baseline']['id']], JSON_UNESCAPED_SLASHES), $uid, $uname]);
        // Classifications of differences that are now part of the baseline no longer apply.
        db()->prepare("UPDATE config_ownership_decisions SET status = 'superseded' WHERE firewall_id = ? AND action = 'classify' AND status = 'active'")
            ->execute([$firewallId]);
        audit_log('drift.ownership.adopt', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => sprintf('Reviewed adoption of %d difference(s) into the baseline (backup #%d)', count($reviewed), (int)$a['observed']['id']),
            'metadata' => ['baseline_id' => $r['baseline_id'], 'set_hash' => $a['set_hash'], 'counts' => $a['counts']]]);
        return ['ok' => true, 'error' => '', 'baseline_id' => $r['baseline_id'], 'adopted' => count($reviewed)];
    }
}

if (!function_exists('own_propose_revert')) {
    /**
     * A draft revert of selected differences: the latest configuration with only those paths set back to their
     * baseline values. Every other local edit is kept, and that is verified by diffing the proposal against both the
     * observed configuration and the baseline. Nothing is queued to the firewall.
     *
     * @param string[] $diffHashes
     */
    function own_propose_revert(int $firewallId, array $diffHashes, string $reason): array {
        $reason = trim($reason);
        if (mb_strlen($reason) < 5 || mb_strlen($reason) > 512) {
            return ['ok' => false, 'error' => 'Give a reason (5 to 512 characters)'];
        }
        $diffHashes = array_values(array_unique(array_filter(array_map('strval', $diffHashes), fn($h) => preg_match('/^[0-9a-f]{64}$/', $h))));
        if (!$diffHashes) {
            return ['ok' => false, 'error' => 'Select at least one difference to revert'];
        }
        $a = own_analyse($firewallId);
        if (!$a['ok']) {
            return ['ok' => false, 'error' => $a['error']];
        }
        $selected = array_values(array_filter($a['items'], fn($i) => in_array($i['hash'], $diffHashes, true)));
        if (count($selected) !== count($diffHashes)) {
            return ['ok' => false, 'error' => 'A selected difference is no longer present; reload the page'];
        }
        $base = drift_load_backup_xml((int)$a['baseline']['backup_id']);
        $obs = drift_load_backup_xml((int)$a['observed']['id']);
        $baseCanon = drift_xml_to_canonical($base['xml']);
        $root = array_key_first($baseCanon['tree']);
        $dom = new DOMDocument();
        $dom->preserveWhiteSpace = true;
        if (!$dom->loadXML($obs['xml'], LIBXML_NONET)) {
            return ['ok' => false, 'error' => 'The latest configuration could not be parsed'];
        }
        $xp = new DOMXPath($dom);
        $ops = [];
        $restored = [];
        foreach ($selected as $i) {
            $op = ['path' => $i['path'], 'change' => $i['change'], 'class' => $i['class'], 'hash' => $i['hash'], 'automatic' => false, 'note' => ''];
            $segments = explode('/', (string)$i['path']);
            $baseVal = $baseCanon['tree'][$root] ?? null;
            foreach ($segments as $seg) {
                $baseVal = is_array($baseVal) && !drift_is_list($baseVal) ? ($baseVal[$seg] ?? null) : null;
            }
            $okSeg = array_reduce($segments, fn($c, $s) => $c && preg_match('/^[A-Za-z_][A-Za-z0-9_.-]*$/', $s), true);
            $nodes = $okSeg ? $xp->query('/' . $dom->documentElement->nodeName . '/' . implode('/', $segments)) : false;
            if ($i['change'] === 'modified' && is_string($baseVal) && $nodes !== false && $nodes->length === 1
                && $nodes->item(0)->childNodes->length <= 1 && !($nodes->item(0)->firstChild instanceof DOMElement)) {
                $nodes->item(0)->textContent = $baseVal;
                $op['automatic'] = true;
                $op['note'] = 'Set back to the baseline value' . (config_secret_path((string)$i['path']) ? ' (secret, value not shown)' : '');
                $restored[] = $i['hash'];
            } else {
                $op['note'] = $i['change'] === 'modified'
                    ? 'Not a single unambiguous value: restore by hand from the baseline backup'
                    : 'An entry was ' . $i['change'] . ': restore by hand (list entries are not reverted automatically)';
            }
            $ops[] = $op;
        }
        $proposed = $dom->saveXML();
        // Verification: proposal vs observed differs only at the restored paths; proposal vs baseline keeps every
        // difference that was not selected (the unrelated local edits).
        $vsObs = own_diff($obs['xml'], (string)$proposed);
        $vsBase = own_diff($base['xml'], (string)$proposed);
        $restoredPaths = array_map(fn($i) => $i['path'], array_filter($selected, fn($i) => in_array($i['hash'], $restored, true)));
        $unexpectedTouch = array_values(array_filter($vsObs['entries'], fn($e) => !in_array($e['path'], $restoredPaths, true)));
        $keptHashes = array_map(fn($e) => $e['hash'], $vsBase['entries']);
        $notSelected = array_values(array_filter($a['items'], fn($i) => !in_array($i['hash'], $diffHashes, true)));
        $preservedOk = !array_filter($notSelected, fn($i) => !in_array($i['hash'], $keptHashes, true));
        $verified = $vsObs['ok'] && $vsBase['ok'] && !$unexpectedTouch && $preservedOk;
        $detail = ['operations' => $ops, 'preserved' => array_map(fn($i) => ['path' => $i['path'], 'class' => $i['class']], $notSelected),
                   'verified' => $verified, 'proposed_sha256' => hash('sha256', (string)$proposed), 'observed_backup_id' => (int)$a['observed']['id'],
                   'baseline_backup_id' => (int)$a['baseline']['backup_id'],
                   'apply' => 'Draft only. Nothing was queued. Apply it through a policy template revision or the confirmed restore path after review.'];
        [$uid, $uname] = own_actor();
        db()->prepare("INSERT INTO config_ownership_decisions (firewall_id, action, baseline_id, observed_backup_id, reason, detail_json, status,
                                                               created_by_user_id, created_by_username)
                       VALUES (?, 'revert_proposal', ?, ?, ?, ?, 'draft', ?, ?)")
            ->execute([$firewallId, (int)$a['baseline']['id'], (int)$a['observed']['id'], $reason, json_encode($detail, JSON_UNESCAPED_SLASHES), $uid, $uname]);
        $id = (int)db()->lastInsertId();
        audit_log('drift.ownership.revert_proposal', ['object_type' => 'firewall', 'object_id' => (string)$firewallId, 'firewall_id' => $firewallId,
            'message' => sprintf('Draft revert #%d of %d difference(s), %d other local edit(s) kept; nothing queued', $id, count($selected), count($notSelected)),
            'metadata' => ['decision_id' => $id, 'verified' => $verified, 'paths' => array_map(fn($o) => $o['path'], $ops)]]);
        return ['ok' => true, 'error' => '', 'id' => $id, 'verified' => $verified, 'operations' => $ops, 'preserved' => count($notSelected)];
    }
}

if (!function_exists('own_check_plans')) {
    /**
     * An unplanned local edit that arrives while a deployment is planned or approved invalidates it: the plan and
     * any approval were bound to the base backup, which no longer describes the firewall. Called when a backup
     * arrives (inc/backup_storage.php) and before an approval binds (policy_deployment_approve). HA secondaries
     * (verified by read-back, never written) and running deployments (the executor re-checks) are left alone.
     *
     * @return int targets invalidated
     */
    function own_check_plans(int $firewallId): int {
        $s = db()->prepare("SELECT t.*, d.status AS dep_status FROM policy_deployment_targets t JOIN policy_deployments d ON d.id = t.deployment_id
                             WHERE t.firewall_id = ? AND t.status IN ('planned','approved') AND d.status IN ('planned','approved')
                               AND t.ha_role <> 'secondary_verify' AND t.base_backup_id IS NOT NULL");
        $s->execute([$firewallId]);
        $targets = $s->fetchAll(PDO::FETCH_ASSOC);
        if (!$targets) {
            return 0;
        }
        $latest = drift_latest_backup($firewallId);
        if ($latest === null) {
            return 0;
        }
        $n = 0;
        foreach ($targets as $t) {
            if ((int)$t['base_backup_id'] === (int)$latest['id']) {
                continue;
            }
            $was = own_backup_hash((int)$t['base_backup_id']);
            $now = own_backup_hash((int)$latest['id']);
            if ($was === null || $now === null || hash_equals($was, $now)) {
                continue;   // unreadable base: the executor's own re-plan decides; identical content: nothing changed
            }
            $why = sprintf('A configuration change appeared on the firewall after this plan was made (backup #%d differs from the plan base #%d); '
                         . 're-plan from the new configuration and approve again', (int)$latest['id'], (int)$t['base_backup_id']);
            require_once __DIR__ . '/policy/policy.php';
            policy_invalidate_target($t, $why, null, ['backup' => $latest]);
            $n++;
        }
        return $n;
    }
}

if (!function_exists('own_approval_precheck')) {
    /**
     * For policy_deployment_approve(): re-check every target firewall for an unplanned local edit that arrived after
     * planning. Null when approval may go ahead, else the refusal it returns (the affected targets are now stale).
     *
     * @return array{ok:false, error:string, approved:0, stale:true}|null
     */
    function own_approval_precheck(array $dep): ?array {
        $n = 0;
        foreach (array_unique(array_map(fn($t) => (int)$t['firewall_id'], $dep['targets'] ?? [])) as $fid) {
            $n += own_check_plans($fid);
        }
        return $n === 0 ? null : ['ok' => false, 'approved' => 0, 'stale' => true,
            'error' => "The configuration of {$n} target firewall(s) changed after this deployment was planned; re-plan and review the new plan before approving"];
    }
}
