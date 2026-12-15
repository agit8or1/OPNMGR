<?php
/**
 * VPN Manager: edit WireGuard peers that were made by hand on the firewall (not by OPNManager).
 *
 * Peers are read from the firewall's newest configuration backup (OPNsense/wireguard/client/clients/client). Peers
 * OPNManager created (remote-access clients, site-to-site peers: deterministic version-5 uuids, recomputed from the
 * database too) are not listed; they change from their own sections.
 *
 * Editable: enabled, name, allowed IPs (tunneladdress), endpoint address and port, keepalive. Not editable: the keys
 * (public key, preshared key), the instance the peer is attached to, and the instances themselves. Changing an
 * instance's listen port or tunnel address is deliberately not offered: a hand-made instance usually has a hand-made
 * WAN rule for its port, which OPNManager would not move with it, so the tunnel would stop.
 *
 * Every edit is a new revision of the firewall's own template (managed_by = 'vpn_hand_made') with ONE
 * wireguard_peer_edit component, and a deployment planned for that firewall only. It then follows the policy pipeline:
 * plan against the newest backup (refused if the peer is gone or its key changed), approval, apply with a pre-change
 * backup, automatic rollback and read-back verification. Nothing here writes to a firewall directly.
 */

require_once __DIR__ . '/wireguard.php';
require_once __DIR__ . '/../policy/policy.php';
require_once __DIR__ . '/../firewall_policy.php';

const VPN_HM_COMPONENT_KEY = 'wg_peer_edit';

if (!function_exists('vpn_hm_peers')) {
    /**
     * Hand-made WireGuard peers in the newest backup.
     * @return array{ok:bool, error:string, peers:array, backup_time:?string}
     */
    function vpn_hm_peers(array $fw): array
    {
        $out = ['ok' => false, 'error' => '', 'peers' => [], 'backup_time' => null];
        $base = policy_base_config((int)$fw['id']);
        if (!$base['ok']) {
            $out['error'] = 'No usable configuration backup: ' . $base['error'];
            return $out;
        }
        $doc = policy_dom_load($base['xml']);
        if (!$doc || $doc->documentElement->nodeName !== 'opnsense') {
            $out['error'] = 'The newest backup is not an OPNsense configuration';
            return $out;
        }
        $out['ok'] = true;
        $out['backup_time'] = $base['backup']['uploaded_at'] ?? ($base['backup']['created_at'] ?? null);
        $root = $doc->documentElement;
        $owned = policy_wg_owned_uuids((int)$fw['id']);
        // Which instance each peer is attached to (instance.peers is a comma list of client uuids).
        $instances = [];
        if ($srv = policy_dom_path($root, 'OPNsense/wireguard/server/servers')) {
            foreach (policy_dom_children($srv, 'server') as $s) {
                foreach (policy_wg_edit_list(policy_dom_text($s, 'peers')) as $u) {
                    $instances[$u][] = (string)policy_dom_text($s, 'name');
                }
            }
        }
        $box = policy_dom_path($root, 'OPNsense/wireguard/client/clients');
        foreach ($box ? policy_dom_children($box, 'client') : [] as $n) {
            $uuid = $n->getAttribute('uuid');
            if ($uuid === '' || policy_wg_is_owned($uuid, $owned)) {
                continue;
            }
            $out['peers'][] = [
                'uuid'          => $uuid,
                'name'          => (string)policy_dom_text($n, 'name'),
                'enabled'       => policy_dom_text($n, 'enabled') === '1',
                'tunneladdress' => policy_wg_edit_list(policy_dom_text($n, 'tunneladdress')),
                'serveraddress' => (string)policy_dom_text($n, 'serveraddress'),
                'serverport'    => (string)policy_dom_text($n, 'serverport'),
                'keepalive'     => (string)policy_dom_text($n, 'keepalive'),
                'instances'     => $instances[$uuid] ?? [],
                'pubkey_sha256' => hash('sha256', (string)policy_dom_text($n, 'pubkey')),
            ];
        }
        return $out;
    }

    /** One hand-made peer by uuid, or null. */
    function vpn_hm_peer(array $fw, string $uuid): ?array
    {
        foreach (vpn_hm_peers($fw)['peers'] as $p) {
            if ($p['uuid'] === $uuid) {
                return $p;
            }
        }
        return null;
    }

    /** Form input to values. */
    function vpn_hm_input(array $in): array
    {
        $nets = is_array($in['tunneladdress'] ?? null) ? $in['tunneladdress'] : (preg_split('/[\s,]+/', (string)($in['tunneladdress'] ?? '')) ?: []);
        $ka = trim((string)($in['keepalive'] ?? ''));
        return [
            'enabled'       => !empty($in['enabled']),
            'name'          => trim((string)($in['name'] ?? '')),
            'tunneladdress' => array_values(array_filter(array_map('trim', array_map('strval', $nets)), fn($v) => $v !== '')),
            'serveraddress' => strtolower(trim((string)($in['serveraddress'] ?? ''))),
            'serverport'    => trim((string)($in['serverport'] ?? '')),
            'keepalive'     => $ka === '' ? 0 : (ctype_digit($ka) ? (int)$ka : -1),
        ];
    }

    /**
     * Validate an edit against the newest backup: shape, then the same review the planner runs.
     * @return array{ok:bool, errors:string[], values:array, peer:?array}
     */
    function vpn_hm_validate(array $fw, string $uuid, array $in): array
    {
        $v = vpn_hm_input($in);
        $fail = fn(array $e, ?array $p = null) => ['ok' => false, 'errors' => $e, 'values' => $v, 'peer' => $p];
        if (platform_adapter($fw)->family() !== 'opnsense') {
            return $fail(['Editing hand-made WireGuard peers is available on verified OPNsense firewalls only']);
        }
        $peer = vpn_hm_peer($fw, $uuid);
        if (!$peer) {
            return $fail(['This WireGuard peer is not a hand-made peer in the newest backup of this firewall']);
        }
        $e = policy_wg_edit_check_values($v, $peer['name']);
        if ($e) {
            return $fail($e, $peer);
        }
        $base = policy_base_config((int)$fw['id']);
        $doc = $base['ok'] ? policy_dom_load($base['xml']) : null;
        if (!$doc) {
            return $fail(['No usable configuration backup'], $peer);
        }
        $r = policy_wg_edit_review($doc->documentElement, $uuid, $peer['pubkey_sha256'], $v, policy_wg_owned_uuids((int)$fw['id']), policy_manager_ips());
        $e = array_merge($r['errors'], $r['blockers']);
        $same = $v['enabled'] === $peer['enabled'] && $v['name'] === $peer['name'] && $v['serveraddress'] === $peer['serveraddress']
            && $v['serverport'] === $peer['serverport'] && (string)($v['keepalive'] ?: '') === $peer['keepalive']
            && array_map('policy_wg_edit_canon', $v['tunneladdress']) === array_map('policy_wg_edit_canon', $peer['tunneladdress']);
        if (!$e && $same) {
            $e[] = 'Nothing was changed';
        }
        return ['ok' => !$e, 'errors' => $e, 'values' => $v, 'peer' => $peer];
    }

    /** The firewall's own template for hand-made edits, created on first use. */
    function vpn_hm_template(array $fw): int
    {
        $name = 'VPN hand-made edits: firewall #' . (int)$fw['id'];
        $q = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'vpn_hand_made' AND name = ?");
        $q->execute([$name]);
        $tid = (int)$q->fetchColumn();
        if (!$tid) {
            db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?,?,?, 'vpn_hand_made')")
                ->execute([$name, 'Edits of hand-made VPN tunnels (WireGuard peers, IPsec, OpenVPN) on ' . $fw['hostname'] . '. Made from the firewall\'s VPN tab; not edited here.', policy_actor()]);
            $tid = (int)db()->lastInsertId();
        }
        return $tid;
    }

    /**
     * Plan an edit of one hand-made peer.
     * @return array{ok:bool, errors:string[], revision_id:int, deployment_id:int}
     */
    function vpn_hm_edit(array $fw, string $uuid, array $in): array
    {
        $fail = fn(array $e) => ['ok' => false, 'errors' => $e, 'revision_id' => 0, 'deployment_id' => 0];
        $val = vpn_hm_validate($fw, $uuid, $in);
        if (!$val['ok']) {
            return $fail($val['errors']);
        }
        $v = $val['values'];
        $p = $val['peer'];
        $content = ['variables' => [], 'components' => [[
            'key' => VPN_HM_COMPONENT_KEY, 'type' => 'wireguard_peer_edit', 'firewall_id' => (int)$fw['id'], 'peer_uuid' => $uuid,
            'pubkey_sha256' => $p['pubkey_sha256'], 'previous_name' => $p['name'], 'enabled' => $v['enabled'], 'name' => $v['name'],
            'tunneladdress' => $v['tunneladdress'], 'serveraddress' => $v['serveraddress'], 'serverport' => $v['serverport'],
            'keepalive' => $v['keepalive'],
        ]]];
        try {
            $tid = vpn_hm_template($fw);
        } catch (Throwable $e) {
            error_log('vpn_hm_edit: ' . $e->getMessage());
            return $fail(['The edit could not be saved']);
        }
        $draft = policy_revision_create_draft($tid, $content);
        if (!$draft['ok']) {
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
                $dep = policy_deployment_create((int)$draft['id'], [(int)$fw['id']], "Hand-made WireGuard peer: edit {$p['name']}");
                $r = $dep['ok'] ? ['ok' => true, 'errors' => [], 'revision_id' => (int)$draft['id'], 'deployment_id' => (int)$dep['id']]
                                : $fail([$dep['error']]);
            }
        }
        $before = ['enabled' => $p['enabled'], 'name' => $p['name'], 'allowed_ips' => $p['tunneladdress'],
                   'endpoint' => $p['serveraddress'] . ($p['serverport'] !== '' ? ':' . $p['serverport'] : ''), 'keepalive' => $p['keepalive']];
        $after = ['enabled' => $v['enabled'], 'name' => $v['name'], 'allowed_ips' => $v['tunneladdress'],
                  'endpoint' => $v['serveraddress'] . ($v['serverport'] !== '' ? ':' . $v['serverport'] : ''), 'keepalive' => $v['keepalive'] ? (string)$v['keepalive'] : ''];
        $changed = array_keys(array_filter($after, fn($x, $k) => $x !== $before[$k], ARRAY_FILTER_USE_BOTH));
        audit_log('vpn.hand_made.edit', ['object_type' => 'firewall', 'object_id' => (string)$fw['id'], 'success' => $r['ok'],
            'message' => "Hand-made WireGuard peer {$p['name']} on {$fw['hostname']}: edit planned (" . implode(', ', $changed) . ')',
            'metadata' => ['peer_uuid' => $uuid, 'before' => $before, 'after' => $after, 'deployment_id' => $r['deployment_id']]]);
        return $r;
    }

    /** The newest deployment of the firewall's hand-made template, or null. */
    function vpn_hm_last_deployment(array $fw): ?array
    {
        $q = db()->prepare("SELECT d.id, d.status FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id
                             WHERE t.managed_by = 'vpn_hand_made' AND t.name = ? ORDER BY d.id DESC LIMIT 1");
        $q->execute(['VPN hand-made edits: firewall #' . (int)$fw['id']]);
        return $q->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}
