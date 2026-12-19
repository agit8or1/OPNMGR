<?php
/**
 * Security profiles (3.97.0). See inc/security/protections.php for the protections and database/migrations/
 * 0046_security_profiles.sql for the model.
 *
 *   security_profiles_ensure_builtin()   create Monitor only / Standard / Enhanced / Strict as drafts if missing
 *   security_profile_draft / _save / _publish / _clone / _export / _import
 *   security_profile_assign()            customer, site or firewall; one profile per firewall (a more specific
 *                                         assignment of another profile excepts the less specific one on that firewall)
 *   security_profile_override()          turn a protection off on one firewall (policy exception); mandatory
 *                                         protections need security.profile_override
 *   security_profile_deploy()            plan a deployment of the published profile to firewalls
 *
 * Publishing compiles the settings into a published revision of the profile's policy template; everything after that
 * (plans, approval, backup, rollback, compliance) is the policy pipeline's.
 */

require_once __DIR__ . '/protections.php';
require_once __DIR__ . '/../policy/policy.php';

const SECURITY_PROFILE_FORMAT = 'opnmgr-security-profile/1';

if (!function_exists('security_profile_get')) {
    function security_profile_get(int $id): ?array
    {
        $q = db()->prepare('SELECT * FROM security_profiles WHERE id = ?');
        $q->execute([$id]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }

    function security_profile_list(): array
    {
        return db()->query("SELECT p.*,
                (SELECT MAX(revision) FROM security_profile_revisions r WHERE r.profile_id = p.id AND r.status = 'published') AS published_revision,
                (SELECT id FROM security_profile_revisions r WHERE r.profile_id = p.id AND r.status = 'draft' LIMIT 1) AS draft_id
              FROM security_profiles p WHERE p.is_retired = 0
              ORDER BY FIELD(p.builtin, 'monitor', 'standard', 'enhanced', 'strict') = 0, FIELD(p.builtin, 'monitor', 'standard', 'enhanced', 'strict'), p.name")
            ->fetchAll(PDO::FETCH_ASSOC);
    }

    /**
     * Unsaved-to-firewalls work: a draft whose settings differ from the published revision (3.131.1). The profiles list,
     * deployments and assigned firewalls use the published revision, so these changes are invisible there until the
     * draft is published. Null when there is no draft, the profile was never published, or the draft is identical.
     * @return null|array{draft_revision:int, published_revision:int, changed:array<string, array{from:array, to:array}>}
     */
    function security_profile_pending_changes(int $profileId): ?array
    {
        $d = security_profile_draft($profileId);
        $p = security_profile_published($profileId);
        if (!$d || !$p) {
            return null;
        }
        $from = security_profile_normalize($p['settings_decoded'] ?? []);
        $to = security_profile_normalize($d['settings_decoded'] ?? []);
        $changed = [];
        foreach ($to as $key => $s) {
            if (($from[$key] ?? null) != $s) {
                $changed[$key] = ['from' => $from[$key] ?? [], 'to' => $s];
            }
        }
        return $changed ? ['draft_revision' => (int)$d['revision'], 'published_revision' => (int)$p['revision'], 'changed' => $changed] : null;
    }

    /** "On", "Monitor" or "Off", with the option that matters (direction, list size), for change summaries. */
    function security_profile_mode_label(array $s): string
    {
        $mode = ['off' => 'Off', 'monitor' => 'Monitor', 'enforce' => 'On'][$s['mode'] ?? 'off'] ?? 'Off';
        $opts = array_filter((array)($s['options'] ?? []), fn($v) => is_string($v));
        if ($mode !== 'Off' && isset($opts['direction'])) {
            $mode .= $opts['direction'] === 'both' ? ', in and out' : ', inbound';
        } elseif ($mode !== 'Off' && isset($opts['size'])) {
            $mode .= ', ' . $opts['size'] . ' list';
        }
        return $mode . (!empty($s['mandatory']) ? ', mandatory' : '');
    }

    function security_profile_revisions(int $profileId): array
    {
        $q = db()->prepare('SELECT * FROM security_profile_revisions WHERE profile_id = ? ORDER BY revision DESC');
        $q->execute([$profileId]);
        return $q->fetchAll(PDO::FETCH_ASSOC);
    }

    /** The newest published revision, with settings decoded. */
    function security_profile_published(int $profileId): ?array
    {
        $q = db()->prepare("SELECT * FROM security_profile_revisions WHERE profile_id = ? AND status = 'published' ORDER BY revision DESC LIMIT 1");
        $q->execute([$profileId]);
        $r = $q->fetch(PDO::FETCH_ASSOC);
        if ($r) { $r['settings_decoded'] = json_decode((string)$r['settings'], true) ?: []; }
        return $r ?: null;
    }

    /** The draft (creating one from the newest revision when asked). */
    function security_profile_draft(int $profileId, bool $create = false): ?array
    {
        $q = db()->prepare("SELECT * FROM security_profile_revisions WHERE profile_id = ? AND status = 'draft' LIMIT 1");
        $q->execute([$profileId]);
        $r = $q->fetch(PDO::FETCH_ASSOC);
        if (!$r && $create) {
            $last = db()->prepare('SELECT settings, revision FROM security_profile_revisions WHERE profile_id = ? ORDER BY revision DESC LIMIT 1');
            $last->execute([$profileId]);
            $l = $last->fetch(PDO::FETCH_ASSOC);
            db()->prepare('INSERT INTO security_profile_revisions (profile_id, revision, status, settings, created_by) VALUES (?,?,"draft",?,?)')
                ->execute([$profileId, (int)($l['revision'] ?? 0) + 1, $l['settings'] ?? json_encode(security_profile_normalize([])), policy_actor()]);
            return security_profile_draft($profileId);
        }
        if ($r) { $r['settings_decoded'] = json_decode((string)$r['settings'], true) ?: []; }
        return $r ?: null;
    }

    /** Create a profile with its template and a first draft. */
    function security_profile_create(string $name, string $description, array $settings, ?string $builtin = null): array
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 64) {
            return ['ok' => false, 'error' => 'Give the profile a name (64 characters at most)', 'id' => 0];
        }
        db()->beginTransaction();
        try {
            db()->prepare('INSERT INTO security_profiles (name, description, builtin, created_by) VALUES (?,?,?,?)')
                ->execute([$name, mb_substr(trim($description), 0, 500) ?: null, $builtin, policy_actor()]);
            $id = (int)db()->lastInsertId();
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'security_profile')")
                ->execute(["Security profile: {$name} (#{$id})", 'Compiled from the security profile; change it in Security Center > Security profiles.', policy_actor()]);
            db()->prepare('UPDATE security_profiles SET template_id = ? WHERE id = ?')->execute([(int)db()->lastInsertId(), $id]);
            db()->prepare('INSERT INTO security_profile_revisions (profile_id, revision, status, settings, created_by) VALUES (?,1,"draft",?,?)')
                ->execute([$id, json_encode(security_profile_normalize($settings)), policy_actor()]);
            db()->commit();
        } catch (PDOException $e) {
            db()->rollBack();
            return ['ok' => false, 'error' => str_contains($e->getMessage(), 'Duplicate') ? 'A profile with that name already exists' : 'The profile could not be saved', 'id' => 0];
        }
        audit_log('security.profile.create', ['object_type' => 'security_profile', 'object_id' => (string)$id, 'message' => "Security profile created: {$name}"]);
        return ['ok' => true, 'error' => '', 'id' => $id];
    }

    /** The shipped profiles, as drafts (publishing needs an enabled feed, so it is a deliberate step). */
    function security_profiles_ensure_builtin(): void
    {
        foreach (security_builtin_profiles() as $key => $b) {
            $q = db()->prepare('SELECT id FROM security_profiles WHERE builtin = ?');
            $q->execute([$key]);
            $id = (int)$q->fetchColumn();
            if (!$id) {
                security_profile_create($b['name'], $b['description'], $b['settings'], $key);
                continue;
            }
            // A shipped profile nobody has published or edited yet follows the shipped definition (new protections in
            // later versions appear in it); once published or changed it is the operator's.
            $settings = json_encode(security_profile_normalize($b['settings']));
            db()->prepare("UPDATE security_profile_revisions SET settings = ?
                            WHERE profile_id = ? AND revision = 1 AND status = 'draft' AND edited = 0")
                ->execute([$settings, $id]);
        }
    }

    function security_profile_save_draft(int $profileId, array $settings, string $notes = ''): array
    {
        $d = security_profile_draft($profileId, true);
        db()->prepare('UPDATE security_profile_revisions SET settings = ?, notes = ?, edited = 1 WHERE id = ? AND status = "draft"')
            ->execute([json_encode(security_profile_normalize($settings)), mb_substr(trim($notes), 0, 500) ?: null, (int)$d['id']]);
        return ['ok' => true, 'error' => ''];
    }

    /** Compile the draft into a published template revision and publish both. */
    function security_profile_publish(int $profileId): array
    {
        $p = security_profile_get($profileId);
        $d = security_profile_draft($profileId);
        if (!$p || !$d) {
            return ['ok' => false, 'errors' => ['There is no draft to publish']];
        }
        $c = security_profile_compile($d['settings_decoded']);
        if (!$c['ok']) {
            return ['ok' => false, 'errors' => $c['errors']];
        }
        $tid = (int)$p['template_id'];
        $draft = policy_revision_create_draft($tid, $c['content']);
        if (!$draft['ok']) {
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft($tid, $c['content']);
        }
        if (!$draft['ok']) {
            return ['ok' => false, 'errors' => [$draft['error']]];
        }
        $pub = policy_revision_publish((int)$draft['id']);
        if (!$pub['ok']) {
            return ['ok' => false, 'errors' => $pub['errors']];
        }
        // Defaults every firewall can override: wan and lan are the usual interface keys.
        foreach (['wan_interface' => 'wan', 'lan_interface' => 'lan'] as $var => $default) {
            $has = db()->prepare("SELECT 1 FROM policy_variable_values WHERE scope_type = 'global' AND template_id = ? AND name = ?");
            $has->execute([$tid, $var]);
            if (!$has->fetchColumn()) {
                policy_variable_set('global', 0, $tid, $var, 'interface', $default);
            }
        }
        db()->prepare("UPDATE security_profile_revisions SET status = 'published', template_revision_id = ?, published_by = ?, published_at = NOW() WHERE id = ?")
            ->execute([(int)$draft['id'], policy_actor(), (int)$d['id']]);
        // A profile assignment means "this profile, as currently published": move existing assignments to the new
        // revision. Firewalls show as pending in compliance until the change is deployed.
        db()->prepare('UPDATE policy_assignments SET revision_id = ? WHERE template_id = ? AND is_active = 1')->execute([(int)$draft['id'], $tid]);
        audit_log('security.profile.publish', ['object_type' => 'security_profile', 'object_id' => (string)$profileId,
            'message' => "Security profile {$p['name']} revision {$d['revision']} published",
            'metadata' => ['template_revision_id' => (int)$draft['id'], 'feeds' => $c['feeds'], 'protections' => array_keys($c['keys'])]]);
        return ['ok' => true, 'errors' => [], 'template_revision_id' => (int)$draft['id']];
    }

    function security_profile_clone(int $profileId, string $name): array
    {
        $p = security_profile_get($profileId);
        $src = security_profile_draft($profileId) ?? security_profile_published($profileId);
        if (!$p || !$src) {
            return ['ok' => false, 'error' => 'Profile not found', 'id' => 0];
        }
        return security_profile_create($name, 'Copy of ' . $p['name'] . ($p['description'] ? ': ' . $p['description'] : ''), $src['settings_decoded']);
    }

    function security_profile_export(int $profileId): ?array
    {
        $p = security_profile_get($profileId);
        $r = security_profile_published($profileId) ?? security_profile_draft($profileId);
        if (!$p || !$r) {
            return null;
        }
        return ['format' => SECURITY_PROFILE_FORMAT, 'name' => $p['name'], 'description' => (string)$p['description'],
                'revision' => (int)$r['revision'], 'status' => $r['status'], 'exported_at' => gmdate('c'), 'settings' => $r['settings_decoded']];
    }

    function security_profile_import(string $json, ?string $name = null): array
    {
        $d = json_decode($json, true);
        if (!is_array($d) || ($d['format'] ?? '') !== SECURITY_PROFILE_FORMAT || !is_array($d['settings'] ?? null)) {
            return ['ok' => false, 'error' => 'Not an OPNManager security profile export (' . SECURITY_PROFILE_FORMAT . ')', 'id' => 0];
        }
        foreach (array_keys($d['settings']) as $k) {
            if (!isset(security_protection_catalog()[$k])) {
                return ['ok' => false, 'error' => "The export uses a protection this version does not have: {$k}", 'id' => 0];
            }
        }
        return security_profile_create($name ?: (string)($d['name'] ?? 'Imported profile'), (string)($d['description'] ?? ''), $d['settings']);
    }

    /** Which profile (template) applies to a firewall, from the policy assignments. */
    function security_profile_for_firewall(array $fw): ?array
    {
        $res = policy_resolve_for_firewall($fw);
        $ex = [];
        foreach (security_profile_list() as $p) {
            if (isset($res['effective'][(int)$p['template_id']])) {
                $exc = policy_active_exceptions((int)$fw['id'], (int)$p['template_id']);
                if (isset($exc['*'])) { $ex[] = $p; continue; }
                return $p + ['assignment' => $res['effective'][(int)$p['template_id']]];
            }
        }
        return null;
    }

    /**
     * security_profile_for_firewall() for many firewalls with a fixed number of statements (performance review
     * 2026-12-15): the profile list, the active assignments and the firewalls' active exceptions are read once, and
     * each revision once, instead of four to five statements per firewall. Same result per firewall.
     *
     * @param array[] $fws firewall rows with id, customer_id and site_id
     * @return array<int, ?array> firewall id => profile (with 'assignment') or null
     */
    function security_profiles_for_firewalls(array $fws): array
    {
        $out = [];
        foreach ($fws as $fw) { $out[(int)$fw['id']] = null; }
        if (!$fws) { return $out; }
        $profiles = security_profile_list();
        $all = policy_active_assignment_rows();
        $ids = array_keys($out);
        $exc = [];
        foreach (array_chunk($ids, 1000) as $chunk) {
            $s = db()->prepare('SELECT * FROM policy_exceptions
                                 WHERE firewall_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ') AND revoked_at IS NULL
                                   AND (expires_at IS NULL OR expires_at > NOW())');
            $s->execute($chunk);
            foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $exc[(int)$r['firewall_id']][(int)$r['template_id']][$r['object_key']] = $r;
            }
        }
        $exceptions = fn(int $fid, int $tid): array => $exc[$fid][$tid] ?? [];
        $revs = [];
        $revision = function (int $id) use (&$revs): ?array {
            if (!array_key_exists($id, $revs)) { $revs[$id] = policy_revision_get($id); }
            return $revs[$id];
        };
        foreach ($fws as $fw) {
            $fid = (int)$fw['id'];
            $res = policy_resolve_rows($fw, policy_assignment_rows_for($fw, $all), $exceptions, $revision);
            foreach ($profiles as $p) {
                if (isset($res['effective'][(int)$p['template_id']])) {
                    if (isset($exceptions($fid, (int)$p['template_id'])['*'])) { continue; }
                    $out[$fid] = $p + ['assignment' => $res['effective'][(int)$p['template_id']]];
                    break;
                }
            }
        }
        return $out;
    }

    /**
     * Assign the published profile at a scope. A firewall keeps one profile: assigning a different profile more
     * specifically excepts the other profile on the affected firewalls, recorded with a reason.
     */
    function security_profile_assign(int $profileId, string $scopeType, int $scopeId): array
    {
        $p = security_profile_get($profileId);
        $pub = $p ? security_profile_published($profileId) : null;
        if (!$pub) {
            return ['ok' => false, 'error' => 'Publish the profile before assigning it'];
        }
        if (!in_array($scopeType, ['customer', 'site', 'firewall'], true)) {
            return ['ok' => false, 'error' => 'Assign to a customer, a site or a firewall'];
        }
        // Replace an earlier assignment of any profile at exactly this scope.
        $tids = array_map(fn($x) => (int)$x['template_id'], security_profile_list());
        if ($tids) {
            $in = implode(',', $tids);
            db()->prepare("UPDATE policy_assignments SET is_active = 0 WHERE scope_type = ? AND scope_id = ? AND is_active = 1 AND template_id IN ({$in})")
                ->execute([$scopeType, $scopeId]);
        }
        $r = policy_assignment_create((int)$p['template_id'], (int)$pub['template_revision_id'], $scopeType, $scopeId);
        if (!$r['ok']) {
            return $r;
        }
        // One profile per firewall: except the other profiles that would still apply from a wider scope.
        $fws = match ($scopeType) {
            'firewall' => [$scopeId],
            'site'     => array_map('intval', db()->query('SELECT id FROM firewalls WHERE site_id = ' . (int)$scopeId)->fetchAll(PDO::FETCH_COLUMN)),
            'customer' => array_map('intval', db()->query('SELECT id FROM firewalls WHERE customer_id = ' . (int)$scopeId)->fetchAll(PDO::FETCH_COLUMN)),
        };
        // Other profiles assigned anywhere in the firewall's scope chain are excepted on it (the resolver would
        // otherwise see two templates owning the same objects and apply neither).
        $rank = ['global' => 0, 'customer' => 1, 'site' => 2, 'firewall' => 3];
        foreach ($fws as $fid) {
            $fw = platform_firewall($fid);
            if (!$fw) { continue; }
            foreach (policy_scope_chain($fw) as [$st, $sid]) {
                if ($rank[$st] >= $rank[$scopeType]) { continue; }   // only wider scopes yield to this assignment
                foreach (security_profile_list() as $other) {
                    $otid = (int)$other['template_id'];
                    if ($otid === (int)$p['template_id'] || isset(policy_active_exceptions($fid, $otid)['*'])) { continue; }
                    $q = db()->prepare('SELECT 1 FROM policy_assignments WHERE template_id = ? AND scope_type = ? AND ' . ($st === 'global' ? 'scope_id IS NULL' : 'scope_id = ?') . ' AND is_active = 1');
                    $q->execute($st === 'global' ? [$otid, $st] : [$otid, $st, $sid]);
                    if ($q->fetchColumn()) {
                        policy_exception_create($fid, $otid, '*', "Uses security profile {$p['name']} ({$scopeType} assignment) instead", policy_actor());
                    }
                }
            }
        }
        audit_log('security.profile.assign', ['object_type' => 'security_profile', 'object_id' => (string)$profileId,
            'message' => "Security profile {$p['name']} assigned to {$scopeType} #{$scopeId}"]);
        return ['ok' => true, 'error' => '', 'assignment_id' => $r['id']];
    }

    /** Turn one protection off on one firewall. Mandatory protections need security.profile_override. */
    function security_profile_override(int $profileId, int $firewallId, string $protection, string $reason, string $owner, ?string $expires = null): array
    {
        $p = security_profile_get($profileId);
        $pub = $p ? security_profile_published($profileId) : null;
        if (!$pub) {
            return ['ok' => false, 'error' => 'Profile not published'];
        }
        $set = $pub['settings_decoded'][$protection] ?? null;
        if (!$set || $set['mode'] === 'off') {
            return ['ok' => false, 'error' => 'That protection is not on in this profile'];
        }
        if (!empty($set['mandatory']) && !(function_exists('can') && can('security.profile_override'))) {
            return ['ok' => false, 'error' => 'This protection is mandatory in the profile; only an administrator can override it'];
        }
        $keys = security_profile_compile($pub['settings_decoded'])['keys'][$protection] ?? [];
        if (!$keys) {
            return ['ok' => false, 'error' => 'Nothing to override'];
        }
        foreach ($keys as $k) {
            $r = policy_exception_create($firewallId, (int)$p['template_id'], $k, $reason, $owner, $expires);
            if (!$r['ok']) {
                return $r;
            }
        }
        audit_log('security.profile.override', ['object_type' => 'security_profile', 'object_id' => (string)$profileId, 'firewall_id' => $firewallId,
            'message' => "Protection {$protection} of {$p['name']} turned off on firewall #{$firewallId}" . (!empty($set['mandatory']) ? ' (mandatory: administrator override)' : ''),
            'metadata' => ['reason' => $reason, 'owner' => $owner, 'expires_at' => $expires]]);
        return ['ok' => true, 'error' => ''];
    }

    /** Overrides in force for a profile: firewall => [protection => exception]. */
    function security_profile_overrides(int $profileId): array
    {
        $p = security_profile_get($profileId);
        $pub = $p ? security_profile_published($profileId) : null;
        if (!$pub) {
            return [];
        }
        $byKey = [];
        foreach (security_profile_compile($pub['settings_decoded'])['keys'] as $prot => $keys) {
            foreach ($keys as $k) { $byKey[$k] = $prot; }
        }
        $q = db()->prepare('SELECT e.*, f.hostname FROM policy_exceptions e JOIN firewalls f ON f.id = e.firewall_id
                             WHERE e.template_id = ? AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at > NOW()) ORDER BY f.hostname');
        $q->execute([(int)$p['template_id']]);
        $out = [];
        foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $e) {
            if (!scope_can_firewall((int)$e['firewall_id'])) { continue; }
            $prot = $e['object_key'] === '*' ? '*' : ($byKey[$e['object_key']] ?? null);
            if ($prot !== null) { $out[(int)$e['firewall_id']][$prot] = $e; }
        }
        return $out;
    }

    /** Plan a deployment of the published profile to firewalls (they must have it assigned). */
    /**
     * Remove a security profile from one firewall (3.134.0), in two steps:
     *  1. it stops applying there: a firewall assignment is removed; an assignment inherited from the customer or site
     *     gets a recorded exception for the whole profile on this firewall (the rest of the customer keeps it);
     *  2. a removal deployment is planned, which deletes everything the profile put on the firewall, through the same
     *     plan, approval, backup, apply and automatic rollback as any change.
     * The management guard keeps the agent reachable throughout, so this is always possible after a bad change.
     * @return array{ok:bool, error:string, deployment_id:int, changes:int}
     */
    function security_profile_remove_from_firewall(int $profileId, int $firewallId, string $actor): array
    {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'deployment_id' => 0, 'changes' => 0];
        $p = security_profile_get($profileId);
        if (!$p) {
            return $fail('Profile not found');
        }
        $tid = (int)$p['template_id'];
        $fw = platform_firewall($firewallId);
        if (!$fw) {
            return $fail('Firewall not found');
        }
        $q = db()->prepare("SELECT id FROM policy_assignments WHERE template_id = ? AND scope_type = 'firewall' AND scope_id = ? AND is_active = 1");
        $q->execute([$tid, $firewallId]);
        $own = $q->fetchAll(PDO::FETCH_COLUMN);
        foreach ($own as $aid) {
            policy_assignment_remove((int)$aid);
        }
        $applies = security_profiles_for_firewalls([['id' => $firewallId, 'customer_id' => $fw['customer_id'] ?? null, 'site_id' => $fw['site_id'] ?? null]])[$firewallId] ?? null;
        if ($applies && (int)$applies['id'] === $profileId) {
            $e = policy_exception_create($firewallId, $tid, '*', "Security profile {$p['name']} removed from this firewall", $actor ?: 'system');
            if (!$e['ok']) {
                return $fail('The profile is inherited from the customer or site and could not be excepted here: ' . $e['error']);
            }
        }
        $pub = security_profile_published($profileId);
        if (!$pub) {
            return ['ok' => true, 'error' => '', 'deployment_id' => 0, 'changes' => 0];   // never published: nothing can be on the firewall
        }
        $d = policy_deployment_create((int)$pub['template_revision_id'], [$firewallId], 'Remove security profile: ' . $p['name'], ['mode' => 'remove']);
        if (!$d['ok']) {
            return $fail('It no longer applies here, but the removal could not be planned: ' . $d['error']);
        }
        $q = db()->prepare('SELECT change_count FROM policy_deployment_targets WHERE deployment_id = ?');
        $q->execute([$d['id']]);
        $changes = (int)$q->fetchColumn();
        audit_log('security.profile.remove_firewall', ['object_type' => 'security_profile', 'object_id' => (string)$profileId, 'firewall_id' => $firewallId,
            'message' => "Security profile {$p['name']} removed from firewall #{$firewallId}; removal deployment #{$d['id']} ({$changes} changes)"]);
        return ['ok' => true, 'error' => '', 'deployment_id' => (int)$d['id'], 'changes' => $changes];
    }

    function security_profile_deploy(int $profileId, array $firewallIds): array
    {
        $p = security_profile_get($profileId);
        $pub = $p ? security_profile_published($profileId) : null;
        if (!$pub) {
            return ['ok' => false, 'error' => 'Publish the profile first', 'id' => 0];
        }
        return policy_deployment_create((int)$pub['template_revision_id'], $firewallIds, 'Security profile: ' . $p['name']);
    }
}
