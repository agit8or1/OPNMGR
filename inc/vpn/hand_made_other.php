<?php
/**
 * VPN Manager: edit IPsec tunnels and OpenVPN instances that were made by hand on the firewall (not by OPNManager).
 * Roadmap vpn.hand_made_other; the WireGuard counterpart is hand_made.php.
 *
 * Tunnels are read from the firewall's newest configuration backup:
 *   IPsec    OPNsense/Swanctl (Connections with their locals, remotes and children) and legacy <ipsec><phase1>/<phase2>;
 *   OpenVPN  OPNsense/OpenVPN/Instances and legacy <openvpn><openvpn-server>/<openvpn-client>.
 * Objects OPNManager created have deterministic version-5 uuids (policy_uuid()) and are not listed; OPNManager never
 * writes the legacy sections, so every legacy tunnel is hand-made.
 *
 * Editable (a safe subset):
 *   IPsec    enabled, description, remote gateway, each child's local and remote networks, a new pre-shared key;
 *   OpenVPN  enabled, description, remote host and port (clients), tunnel network (where the instance has one),
 *            remote networks (routes).
 * Not editable: identities, authentication methods, proposals, certificates, keys other than the IPsec pre-shared key,
 * listen ports and protocols (a hand-made tunnel usually has a hand-made WAN rule for its port, which OPNManager would
 * not move with it).
 *
 * Every edit is a new revision of the firewall's own hand-made template (the one WireGuard peer edits use,
 * managed_by = 'vpn_hand_made') with ONE ipsec_tunnel_edit or openvpn_instance_edit component, and a deployment for
 * that firewall only. It then follows the policy pipeline: plan against the newest backup (refused if the tunnel is
 * gone or what identifies it changed), approval, apply with a pre-change backup, automatic rollback and read-back
 * verification. Nothing here writes to a firewall directly.
 *
 * A new pre-shared key is typed by the operator (the other side needs the same key), stored encrypted in
 * vpn_hand_made_secrets, referenced from the revision by id and SHA-256 of the ciphertext, and never shown, logged or
 * put into a plan.
 */

require_once __DIR__ . '/hand_made.php';
require_once __DIR__ . '/../crypto.php';

if (!function_exists('vpn_hmo_tunnels')) {
    /**
     * Hand-made IPsec tunnels and OpenVPN instances in the newest backup.
     * @return array{ok:bool, error:string, ipsec:array, openvpn:array, backup_time:?string}
     */
    function vpn_hmo_tunnels(array $fw): array
    {
        $out = ['ok' => false, 'error' => '', 'ipsec' => [], 'openvpn' => [], 'backup_time' => null];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            $out['error'] = 'Editing hand-made IPsec and OpenVPN tunnels is available on verified OPNsense firewalls only';
            return $out;
        }
        $root = vpn_hmo_root($fw, $out['error'], $out['backup_time']);
        if ($root === null) {
            return $out;
        }
        $out['ok'] = true;
        foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/Swanctl/Connections') ?? $root, 'Connection') as $n) {
            $u = $n->getAttribute('uuid');
            if ($u === '' || policy_wg_is_owned($u, [])) { continue; }
            $out['ipsec'][] = policy_hmo_ipsec_describe($root, policy_hmo_ipsec_find($root, $u), $u);
        }
        foreach (policy_dom_children(policy_dom_child($root, 'ipsec') ?? $root, 'phase1') as $n) {
            $ike = (string)policy_dom_text($n, 'ikeid');
            if (!ctype_digit($ike)) { continue; }
            $out['ipsec'][] = policy_hmo_ipsec_describe($root, policy_hmo_ipsec_find($root, 'ikeid:' . $ike), 'ikeid:' . $ike);
        }
        foreach (policy_dom_children(policy_dom_path($root, 'OPNsense/OpenVPN/Instances') ?? $root, 'Instance') as $n) {
            $u = $n->getAttribute('uuid');
            if ($u === '' || policy_wg_is_owned($u, [])) { continue; }
            $out['openvpn'][] = policy_hmo_ovpn_describe(policy_hmo_ovpn_find($root, $u), $u);
        }
        foreach (['openvpn-server', 'openvpn-client'] as $tag) {
            foreach (policy_dom_children(policy_dom_child($root, 'openvpn') ?? $root, $tag) as $n) {
                $id = (string)policy_dom_text($n, 'vpnid');
                if (!ctype_digit($id)) { continue; }
                $out['openvpn'][] = policy_hmo_ovpn_describe(policy_hmo_ovpn_find($root, "{$tag}:{$id}"), "{$tag}:{$id}");
            }
        }
        return $out;
    }

    /** The configuration root of the newest backup, or null with an error. */
    function vpn_hmo_root(array $fw, ?string &$error = null, ?string &$time = null): ?DOMElement
    {
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok']) {
            $error = 'No usable configuration backup: ' . $base['error'];
            return null;
        }
        $doc = policy_dom_load($base['xml']);
        if (!$doc || $doc->documentElement->nodeName !== 'opnsense') {
            $error = 'The newest backup is not an OPNsense configuration';
            return null;
        }
        $time = $base['backup']['uploaded_at'] ?? ($base['backup']['created_at'] ?? null);
        return $doc->documentElement;
    }

    /** One hand-made tunnel by reference, with 'protocol' => ipsec|openvpn, or null. */
    function vpn_hmo_tunnel(array $fw, string $ref): ?array
    {
        $l = vpn_hmo_tunnels($fw);
        foreach (['ipsec', 'openvpn'] as $p) {
            foreach ($l[$p] as $t) {
                if ($t['ref'] === $ref) { return $t + ['protocol' => $p]; }
            }
        }
        return null;
    }

    /** Form input to values. A pre-shared key is taken only when both fields are filled in and equal. */
    function vpn_hmo_input(array $t, array $in): array
    {
        $nets = fn($x) => array_values(array_filter(array_map('trim', is_array($x) ? array_map('strval', $x) : (preg_split('/[\s,]+/', (string)$x) ?: [])),
                                                    fn($v) => $v !== ''));
        $v = ['enabled' => !empty($in['enabled']), 'description' => trim((string)($in['description'] ?? '')),
              'remote_host' => trim((string)($in['remote_host'] ?? ''))];
        if ($t['protocol'] === 'ipsec') {
            $v['children'] = [];
            foreach ($t['children'] as $k) {
                $row = [];
                foreach (['local', 'remote'] as $side) {
                    // Only the sides that can be edited are taken from the form; the others are left as they are.
                    if ($k[$side] !== null && $k['editable'] && isset($in["child_{$side}"][$k['ref']])) {
                        $row[$side] = $nets($in["child_{$side}"][$k['ref']]);
                    }
                }
                if ($row) { $v['children'][$k['ref']] = $row; }
            }
            $psk = (string)($in['new_psk'] ?? '');
            $v['psk'] = $psk === '' ? null : $psk;
            $v['psk_mismatch'] = $psk !== '' && !hash_equals($psk, (string)($in['new_psk_confirm'] ?? ''));
        } else {
            $v['remote_port'] = trim((string)($in['remote_port'] ?? ''));
            $v['tunnel_network'] = trim((string)($in['tunnel_network'] ?? ''));
            $v['remote_networks'] = $nets($in['remote_networks'] ?? '');
        }
        return $v;
    }

    /** The component an edit is made of. */
    function vpn_hmo_component(array $fw, array $t, array $v, int $secretId = 0, string $secretSha = ''): array
    {
        if ($t['protocol'] === 'ipsec') {
            $kids = [];
            foreach ($v['children'] as $ref => $row) { $kids[] = ['ref' => (string)$ref] + $row; }
            return ['key' => 'ipsec_edit', 'type' => 'ipsec_tunnel_edit', 'firewall_id' => (int)$fw['id'], 'tunnel_ref' => $t['ref'], 'layout' => $t['layout'],
                    'fingerprint' => $t['fingerprint'], 'previous_name' => $t['name'], 'enabled' => $v['enabled'], 'description' => $v['description'],
                    'remote_host' => $v['remote_host'], 'children' => $kids, 'psk_secret_id' => $secretId, 'psk_sha256' => $secretSha,
                    'psk_ref' => $v['psk'] !== null ? $t['psk']['ref'] : ''];
        }
        return ['key' => 'ovpn_edit', 'type' => 'openvpn_instance_edit', 'firewall_id' => (int)$fw['id'], 'instance_ref' => $t['ref'], 'layout' => $t['layout'],
                'fingerprint' => $t['fingerprint'], 'previous_name' => $t['name'], 'enabled' => $v['enabled'], 'description' => $v['description'],
                'remote_host' => $v['remote_host'], 'remote_port' => $v['remote_port'], 'tunnel_network' => $v['tunnel_network'],
                'remote_networks' => $v['remote_networks']];
    }

    /**
     * Validate an edit against the newest backup by running the planner on a copy of it. Returns the before/after
     * preview (field changes; a key appears only as "(hidden) -> (new key)").
     * @return array{ok:bool, errors:string[], warnings:string[], values:array, tunnel:?array, changes:array}
     */
    function vpn_hmo_validate(array $fw, string $ref, array $in): array
    {
        $r = ['ok' => false, 'errors' => [], 'warnings' => [], 'values' => [], 'tunnel' => null, 'changes' => []];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            $r['errors'][] = 'Editing hand-made IPsec and OpenVPN tunnels is available on verified OPNsense firewalls only';
            return $r;
        }
        $t = vpn_hmo_tunnel($fw, $ref);
        if (!$t) {
            $r['errors'][] = 'This tunnel is not a hand-made IPsec tunnel or OpenVPN instance in the newest backup of this firewall';
            return $r;
        }
        $r['tunnel'] = $t;
        $v = $r['values'] = vpn_hmo_input($t, $in);
        if (!empty($v['psk_mismatch'])) {
            $r['errors'][] = 'The two entries of the new pre-shared key differ';
            return $r;
        }
        $root = vpn_hmo_root($fw, $err);
        if ($root === null) {
            $r['errors'][] = (string)$err;
            return $r;
        }
        $c = vpn_hmo_component($fw, $t, $v);
        $obj = $t['protocol'] === 'ipsec' ? policy_hmo_ipsec_object($c['key'], $c, $v['psk']) : policy_hmo_ovpn_object($c['key'], $c);
        $plan = ['errors' => [], 'blockers' => [], 'warnings' => [], 'changes' => [], 'managed' => []];
        $ctx = ['firewall_id' => (int)$fw['id'], 'manager_ips' => policy_manager_ips()];
        if ($t['protocol'] === 'ipsec') {
            policy_plan_ipsec_tunnel_edit($root, [$obj], $plan, $ctx);
        } else {
            policy_plan_openvpn_instance_edit($root, [$obj], $plan, $ctx);
        }
        $r['errors'] = array_values(array_unique(array_merge($plan['errors'], $plan['blockers'])));
        $r['warnings'] = $plan['warnings'];
        $r['changes'] = array_values(array_filter($plan['changes'], fn($ch) => $ch['op'] !== 'unchanged'));
        if (!$r['errors'] && !$r['changes']) {
            $r['errors'][] = 'Nothing was changed';
        }
        $r['ok'] = !$r['errors'];
        return $r;
    }

    /**
     * Plan an edit of one hand-made tunnel.
     * @return array{ok:bool, errors:string[], revision_id:int, deployment_id:int}
     */
    function vpn_hmo_edit(array $fw, string $ref, array $in): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $val = vpn_hmo_validate($fw, $ref, $in);
        if (!$val['ok']) {
            return $fail($val['errors']);
        }
        $t = $val['tunnel'];
        $v = $val['values'];
        $secretId = 0;
        $secretSha = '';
        try {
            if ($t['protocol'] === 'ipsec' && $v['psk'] !== null) {
                $enc = opnmgr_encrypt($v['psk']);
                db()->prepare('INSERT INTO vpn_hand_made_secrets (firewall_id, tunnel_ref, secret_enc, created_by) VALUES (?,?,?,?)')
                    ->execute([(int)$fw['id'], $t['ref'], $enc, policy_actor()]);
                $secretId = (int)db()->lastInsertId();
                $secretSha = hash('sha256', (string)$enc);
            }
            $tid = vpn_hm_template($fw);
        } catch (Throwable $e) {
            error_log('vpn_hmo_edit: ' . get_class($e));   // never the message: it could carry input
            return $fail(['The edit could not be saved']);
        }
        $content = ['variables' => [], 'components' => [vpn_hmo_component($fw, $t, $v, $secretId, $secretSha)]];
        $what = $t['protocol'] === 'ipsec' ? 'IPsec tunnel' : 'OpenVPN instance';
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok'] && !empty($draft['id'])) {
            // A stale draft (an interrupted earlier edit) is replaced: drafts of this template are never edited by hand.
            db()->prepare('DELETE FROM policy_template_revisions WHERE id = ? AND status = "draft"')->execute([$draft['id']]);
            $draft = policy_revision_create_draft($tid, $content);
        }
        $r = $fail([$draft['error'] ?? 'The revision could not be created']);
        if ($draft['ok']) {
            $pub = policy_revision_publish((int)$draft['id']);
            if (!$pub['ok']) {
                $r = $fail($pub['errors']);
            } else {
                $dep = policy_deployment_create((int)$draft['id'], [(int)$fw['id']], "Hand-made {$what}: edit {$t['name']}");
                $r = $dep['ok'] ? ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']]
                                : $fail([$dep['error']]);
            }
        }
        // Audit: the field changes, with any key masked (the preview already masks it); the key itself never.
        $fields = [];
        foreach ($val['changes'] as $ch) {
            foreach ($ch['fields'] as $f => $d) { $fields[$ch['kind'] . ':' . $ch['identity'] . ':' . $f] = $d; }
        }
        audit_log('vpn.hand_made.edit', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => "Hand-made {$what} {$t['name']} on {$fw['hostname']}: edit planned" . ($secretId ? ' (new pre-shared key)' : ''),
            'metadata' => ['protocol' => $t['protocol'], 'tunnel_ref' => $t['ref'], 'changes' => policy_redact($fields),
                           'new_key' => $secretId > 0, 'deployment_id' => $r['deployment_id']]]);
        return $r;
    }
}
