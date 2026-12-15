<?php
/**
 * Firewall certificates: issue and renew a firewall's certificate with the OPNsense ACME client plugin
 * (os-acme-client), configured through the policy pipeline. Roadmap cert.firewall_acme; the planner and the design
 * rationale are in inc/policy/render_acme.php.
 *
 * Each firewall has its own template (managed_by = 'cert_acme') whose revisions hold ONE acme_certificate component:
 * the whole desired configuration. Saving publishes a new revision and plans a deployment for that firewall only; the
 * deployment then follows the policy pipeline (approval, two-person approval when it is on, apply only on designated
 * lab firewalls with a pre-change backup, the on-device recovery timer and read-back verification). Nothing here
 * writes to a firewall.
 *
 * Plugin presence is read from the newest stored configuration backup (system/firmware/plugins and the plugin's
 * section); OPNManager never installs a package. pfSense is not supported.
 *
 * DNS provider credentials are typed by the operator, stored encrypted in firewall_acme_secrets, referenced from the
 * revision by id and SHA-256 of the ciphertext, and never shown, logged or put into a plan. Saving again without
 * typing them keeps the stored ones when the provider is unchanged.
 */

require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../crypto.php';
require_once __DIR__ . '/../firewall_health.php';

if (!defined('FIREWALL_ACME_KEY')) {
    define('FIREWALL_ACME_KEY', 'acme');
}

if (!function_exists('firewall_acme_template_id')) {
    function firewall_acme_template_name(array $fw): string
    {
        return 'Firewall certificates (ACME): firewall #' . (int)$fw['id'];
    }

    /** The firewall's ACME template id, or 0 when there is none yet. */
    function firewall_acme_template_id(array $fw): int
    {
        $q = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'cert_acme' AND name = ?");
        $q->execute([firewall_acme_template_name($fw)]);
        return (int)$q->fetchColumn();
    }

    function firewall_acme_template(array $fw): int
    {
        $tid = firewall_acme_template_id($fw);
        if (!$tid) {
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'cert_acme')")
                ->execute([firewall_acme_template_name($fw), 'Certificate issued and renewed by the ACME client plugin on ' . $fw['hostname']
                           . '. Made from Firewall certificates (ACME); not edited here.', policy_actor()]);
            $tid = (int)db()->lastInsertId();
        }
        return $tid;
    }

    /**
     * The configuration in force: the newest published revision's component, and the newest deployment of it.
     * @return array{component:?array, revision_id:int, deployment:?array}
     */
    function firewall_acme_current(array $fw): array
    {
        $out = ['component' => null, 'revision_id' => 0, 'deployment' => null];
        $tid = firewall_acme_template_id($fw);
        if (!$tid) {
            return $out;
        }
        $q = db()->prepare("SELECT id FROM policy_template_revisions WHERE template_id = ? AND status = 'published' ORDER BY revision DESC LIMIT 1");
        $q->execute([$tid]);
        $rid = (int)$q->fetchColumn();
        if ($rid) {
            $rev = policy_revision_get($rid);
            foreach ((array)($rev['content_decoded']['components'] ?? []) as $c) {
                if (($c['type'] ?? '') === 'acme_certificate') { $out['component'] = $c; }
            }
            $out['revision_id'] = $rid;
        }
        $d = db()->prepare('SELECT d.id, d.status, d.created_at, d.created_by, t.status AS target_status
                              FROM policy_deployments d LEFT JOIN policy_deployment_targets t ON t.deployment_id = d.id AND t.firewall_id = ?
                             WHERE d.template_id = ? ORDER BY d.id DESC LIMIT 1');
        $d->execute([(int)$fw['id'], $tid]);
        $out['deployment'] = $d->fetch(PDO::FETCH_ASSOC) ?: null;
        return $out;
    }

    /**
     * Whether the firewall can be configured: OPNsense, a usable backup, and the plugin installed.
     * @return array{ok:bool, family:string, plugin:array, error:string, backup_time:?string, root:?DOMElement}
     */
    function firewall_acme_state(array $fw): array
    {
        $family = platform_adapter($fw)->family();
        $out = ['ok' => false, 'family' => (string)$family, 'plugin' => policy_acme_plugin_state(null), 'error' => '', 'backup_time' => null, 'root' => null];
        if ($family !== 'opnsense') {
            $out['error'] = $out['plugin']['reason'];
            return $out;
        }
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok']) {
            $out['error'] = 'No usable configuration backup: ' . $base['error'] . '. Plugin presence is read from the newest backup.';
            return $out;
        }
        $doc = policy_dom_load($base['xml']);
        if (!$doc || $doc->documentElement->nodeName !== 'opnsense') {
            $out['error'] = 'The newest backup is not an OPNsense configuration';
            return $out;
        }
        $out['root'] = $doc->documentElement;
        $out['backup_time'] = $base['backup']['uploaded_at'] ?? ($base['backup']['created_at'] ?? null);
        $out['plugin'] = policy_acme_plugin_state($out['root']);
        $out['error'] = $out['plugin']['ready'] ? '' : $out['plugin']['reason'];
        $out['ok'] = $out['plugin']['ready'];
        return $out;
    }

    /**
     * Form input to values. Credentials are taken from cred[<field>]; when none is typed and the provider is the one
     * already stored, the stored credentials are kept (reuse_secret).
     */
    function firewall_acme_input(array $in, ?array $current): array
    {
        $domains = preg_split('/[\s,;]+/u', trim((string)($in['domains'] ?? '')), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $provider = (string)($in['dns_provider'] ?? '');
        $creds = [];
        foreach ((policy_acme_providers()[$provider]['fields'] ?? []) as $id => $f) {
            $v = trim((string)($in['cred'][$id] ?? ''));
            if ($v !== '') { $creds[$id] = $v; }
        }
        $method = (string)($in['validation'] ?? 'http01');
        $reuse = $method === 'dns01' && !$creds && $current !== null && ($current['validation'] ?? '') === 'dns01'
              && (string)($current['dns_provider'] ?? '') === $provider && (int)($current['secret_id'] ?? 0) > 0;
        return ['environment' => (string)($in['environment'] ?? 'production') === 'staging' ? 'staging' : 'production',
                'email' => trim((string)($in['email'] ?? '')), 'domains_raw' => $domains, 'validation' => $method,
                'dns_provider' => $method === 'dns01' ? $provider : '', 'dns_sleep' => (int)($in['dns_sleep'] ?? 0),
                'key_type' => (string)($in['key_type'] ?? 'ec256'), 'renew_days' => (int)($in['renew_days'] ?? 60),
                'restart_gui' => !empty($in['restart_gui']), 'creds' => $method === 'dns01' ? $creds : [], 'reuse_secret' => $reuse];
    }

    /** Decrypted stored credentials of a component, or null. */
    function firewall_acme_stored_creds(array $fw, array $c): ?array
    {
        $q = db()->prepare('SELECT secret_enc FROM firewall_acme_secrets WHERE id = ? AND firewall_id = ? AND provider = ?');
        $q->execute([(int)($c['secret_id'] ?? 0), (int)$fw['id'], (string)($c['dns_provider'] ?? '')]);
        $enc = $q->fetchColumn();
        if ($enc === false || !hash_equals((string)($c['secret_sha256'] ?? ''), hash('sha256', (string)$enc))) {
            return null;
        }
        $p = opnmgr_decrypt((string)$enc);
        $j = is_string($p) ? json_decode($p, true) : null;
        return is_array($j) ? $j : null;
    }

    /**
     * Validate a configuration against the newest backup by running the planner on a copy of it. Returns the
     * before/after preview with credentials masked.
     * @return array{ok:bool, errors:string[], warnings:string[], values:array, changes:array, state:array}
     */
    function firewall_acme_validate(array $fw, array $in, bool $remove = false): array
    {
        $r = ['ok' => false, 'errors' => [], 'warnings' => [], 'values' => [], 'changes' => [], 'state' => []];
        $state = firewall_acme_state($fw);
        $r['state'] = array_diff_key($state, ['root' => 1]);
        if (!$state['ok']) {
            $r['errors'][] = $state['error'];
            return $r;
        }
        $cur = firewall_acme_current($fw);
        if ($remove) {
            if ($cur['component'] === null || !empty($cur['component']['removed'])) {
                $r['errors'][] = 'There is no ACME configuration from OPNManager on this firewall to remove';
                return $r;
            }
            $objects = [['kind' => 'acme', 'key' => FIREWALL_ACME_KEY, 'origin' => FIREWALL_ACME_KEY, 'removed' => true]];
        } else {
            $v = firewall_acme_input($in, $cur['component']);
            $r['values'] = array_merge($v, ['creds' => []]);   // never returned: the caller re-reads them from the request when it saves
            $d = policy_acme_domains($v['domains_raw'], $v['validation']);
            $creds = $v['creds'];
            if ($v['reuse_secret']) {
                $creds = firewall_acme_stored_creds($fw, $cur['component']) ?? [];
                if (!$creds) { $r['errors'][] = 'The stored DNS provider credentials cannot be read; enter them again'; }
            }
            $o = policy_acme_object(FIREWALL_ACME_KEY, ['domains' => $d['domains']] + $v, $creds);
            $r['errors'] = array_values(array_unique(array_merge($r['errors'], $d['errors'], policy_acme_check($o, $d['ok']))));
            if ($r['errors']) {
                return $r;
            }
            $r['values']['domains'] = $d['domains'];
            $objects = [$o, ['kind' => 'acme_cron', 'key' => FIREWALL_ACME_KEY . '__renew', 'origin' => FIREWALL_ACME_KEY,
                             'minute' => (string)(((int)$fw['id'] * 11 + 17) % 60), 'hour' => (string)(2 + (int)$fw['id'] % 4)]];
        }
        $root = $state['root'];
        $plan = ['errors' => [], 'blockers' => [], 'warnings' => [], 'changes' => [], 'managed' => []];
        policy_plan_acme($root->ownerDocument, $root, firewall_acme_template_id($fw), $objects, $plan, ['firewall_id' => (int)$fw['id']]);
        $r['errors'] = array_values(array_unique(array_merge($plan['errors'], $plan['blockers'])));
        $r['warnings'] = array_values(array_unique($plan['warnings']));
        $r['changes'] = array_values(array_filter($plan['changes'], fn($ch) => $ch['op'] !== 'unchanged'));
        if (!$r['errors'] && !$r['changes']) {
            $r['errors'][] = 'Nothing would change: the firewall already has this configuration';
        }
        $r['ok'] = !$r['errors'];
        return $r;
    }

    /**
     * Save the configuration (or its removal) as a new revision and plan a deployment for this firewall.
     * @return array{ok:bool, errors:string[], revision_id:int, deployment_id:int}
     */
    function firewall_acme_save(array $fw, array $in, bool $remove = false): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $val = firewall_acme_validate($fw, $in, $remove);
        if (!$val['ok']) {
            return $fail($val['errors']);
        }
        $cur = firewall_acme_current($fw)['component'];
        $newSecret = false;
        try {
            if ($remove) {
                $comp = ['key' => FIREWALL_ACME_KEY, 'type' => 'acme_certificate', 'firewall_id' => (int)$fw['id'], 'removed' => true];
            } else {
                $v = $val['values'];
                $v['creds'] = firewall_acme_input($in, $cur)['creds'];
                $sid = 0;
                $sha = '';
                if ($v['validation'] === 'dns01') {
                    if ($v['reuse_secret']) {
                        $sid = (int)$cur['secret_id'];
                        $sha = (string)$cur['secret_sha256'];
                    } else {
                        $enc = opnmgr_encrypt((string)json_encode($v['creds']));
                        db()->prepare('INSERT INTO firewall_acme_secrets (firewall_id, provider, secret_enc, created_by) VALUES (?,?,?,?)')
                            ->execute([(int)$fw['id'], $v['dns_provider'], $enc, policy_actor()]);
                        $sid = (int)db()->lastInsertId();
                        $sha = hash('sha256', (string)$enc);
                        $newSecret = true;
                    }
                }
                $comp = ['key' => FIREWALL_ACME_KEY, 'type' => 'acme_certificate', 'firewall_id' => (int)$fw['id'], 'environment' => $v['environment'],
                         'email' => $v['email'], 'domains' => $v['domains'], 'validation' => $v['validation'], 'dns_provider' => $v['dns_provider'],
                         'dns_sleep' => $v['dns_sleep'], 'secret_id' => $sid, 'secret_sha256' => $sha, 'key_type' => $v['key_type'],
                         'renew_days' => $v['renew_days'], 'restart_gui' => $v['restart_gui'], 'removed' => false];
            }
            $tid = firewall_acme_template($fw);
        } catch (Throwable $e) {
            error_log('firewall_acme_save: ' . get_class($e));   // never the message: it could carry input
            return $fail(['The configuration could not be saved']);
        }
        $content = ['variables' => [], 'components' => [$comp]];
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok'] && !empty($draft['id'])) {
            // A stale draft (an interrupted earlier save) is replaced: drafts of this template are never edited by hand.
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft($tid, $content);
        }
        $what = $remove ? 'remove the ACME configuration' : 'certificate for ' . implode(', ', $comp['domains']);
        $r = $fail([$draft['error'] ?? 'The revision could not be created']);
        if ($draft['ok']) {
            $pub = policy_revision_publish((int)$draft['id']);
            if (!$pub['ok']) {
                $r = $fail($pub['errors']);
            } else {
                $dep = policy_deployment_create((int)$draft['id'], [(int)$fw['id']], mb_substr("Firewall certificate (ACME): {$what}", 0, 255));
                $r = $dep['ok'] ? ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']]
                                : $fail([$dep['error']]);
            }
        }
        // Audit: the configuration and the field changes, credentials masked (the preview already masks them); never a credential.
        $fields = [];
        foreach ($val['changes'] as $ch) {
            foreach ($ch['fields'] as $f => $d) { $fields[$ch['kind'] . ':' . $f] = $d; }
        }
        $summary = $remove ? ['removed' => true] : ['environment' => $comp['environment'], 'email' => $comp['email'], 'domains' => $comp['domains'],
            'validation' => $comp['validation'], 'dns_provider' => $comp['dns_provider'], 'key_type' => $comp['key_type'],
            'renew_days' => $comp['renew_days'], 'restart_gui' => $comp['restart_gui']];
        audit_log('cert.acme.plan', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'firewall_id' => (int)$fw['id'], 'success' => $r['ok'],
            'message' => "Firewall certificate (ACME) on {$fw['hostname']}: {$what} planned" . ($newSecret ? ' (new DNS provider credentials)' : ''),
            'metadata' => policy_redact(['configuration' => $summary, 'changes' => $fields, 'new_credentials' => $newSecret,
                                         'deployment_id' => $r['deployment_id']])]);
        return $r;
    }

    /**
     * Certificates the agent reports that this configuration covers (by subject or name), newest expiry first.
     * Metadata only, from existing certificate telemetry.
     */
    function firewall_acme_reported(array $fw, array $domains): array
    {
        $out = [];
        foreach (health_for_firewall((int)$fw['id'])['certificates'] as $c) {
            $hay = strtolower((string)$c['subject'] . ' ' . (string)$c['name']);
            $match = false;
            foreach ($domains as $d) {
                if ($d !== '' && str_contains($hay, strtolower($d))) { $match = true; }
            }
            $c['acme_match'] = $match;
            $c['severity'] = health_cert_severity($c['days_remaining'] === null ? null : (int)$c['days_remaining']);
            $c['in_use_flag'] = health_cert_in_use($c);
            $out[] = $c;
        }
        usort($out, fn($a, $b) => [$b['acme_match'], $a['days_remaining'] === null, (int)$a['days_remaining']]
                               <=> [$a['acme_match'], $b['days_remaining'] === null, (int)$b['days_remaining']]);
        return $out;
    }
}
