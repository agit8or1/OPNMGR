<?php
/**
 * OPNMGR policy templates: the template model.
 *
 *   policy_component_catalog()   the bounded set of typed components
 *   policy_component_compat()    per component, per platform: supported or why not
 *   policy_validate_content()    structural validation of a revision's content
 *   policy_template_* / policy_revision_*  lifecycle (draft -> published -> retired)
 *
 * Why the feature set is bounded: every component here has a hand-written,
 * structured renderer for each platform dialect (OPNsense MVC, OPNsense
 * legacy, pfSense). A free-form "set this XML path" component would make the
 * semantic preview, the idempotency guarantee and the secret redaction
 * unprovable, so it is deliberately not offered.
 *
 * Published revisions are immutable. The content hash is computed over the
 * canonical JSON at publish time and re-checked every time a revision is
 * planned, so a row edited behind the application's back is refused rather
 * than deployed.
 *
 * @since 3.79.0
 */

require_once __DIR__ . '/../audit.php';

if (!defined('POLICY_SCOPES')) {
    /** Precedence, least to most specific. A later scope overrides an earlier one. */
    define('POLICY_SCOPES', ['global', 'customer', 'site', 'firewall']);
}

if (!function_exists('policy_component_catalog')) {
    /**
     * The components a template may contain.
     *
     * fields: name => [type, required, default]
     *   type is one of the variable types (see policy_variable_types()), or
     *   'enum:a|b|c', 'bool', 'text', 'alias_name', 'endpoint', 'port_ref',
     *   'list:<type>', 'iface_list'
     * sync:   the HA sync item names (OPNsense syncitems / pfSense
     *         synchronizeX) that carry this component to an HA peer.
     */
    function policy_component_catalog(): array {
        return [
            'alias' => [
                'label'  => 'Alias (host / network / port)',
                'fields' => [
                    'name'        => ['alias_name', true, null],
                    'alias_type'  => ['enum:host|network|port', true, null],
                    'content'     => ['list:alias_entry', true, null],
                    'description' => ['text', false, ''],
                ],
                'sync' => ['aliases'],
            ],
            'filter_rule' => [
                'label'  => 'Filter rule',
                'fields' => [
                    'action'           => ['enum:pass|block|reject', true, null],
                    'interfaces'       => ['iface_list', true, null],
                    'direction'        => ['enum:in|out|any', false, 'in'],
                    'ipprotocol'       => ['enum:inet|inet6|inet46', false, 'inet'],
                    'protocol'         => ['protocol', false, 'any'],
                    'source'           => ['endpoint', false, 'any'],
                    'source_port'      => ['port_ref', false, ''],
                    'destination'      => ['endpoint', false, 'any'],
                    'destination_port' => ['port_ref', false, ''],
                    'log'              => ['bool', false, false],
                    'floating'         => ['bool', false, false],
                    'position'         => ['enum:top|bottom', false, 'top'],
                    'description'      => ['text', false, ''],
                ],
                'sync' => ['rules'],
            ],
            'dns_servers' => [
                'label'  => 'System DNS servers',
                'fields' => ['servers' => ['list:ip', true, null]],
                // pfSense "dns" sync is the DNS forwarder, not system DNS;
                // OPNsense does not sync system/dnsserver either.
                'sync' => [],
            ],
            'ntp_servers' => [
                'label'  => 'NTP servers',
                'fields' => ['servers' => ['list:host', true, null]],
                'sync' => ['ntpd'],
            ],
            'management_access' => [
                'label'  => 'Management access restriction (alias + rule)',
                'fields' => [
                    'interface'    => ['interface', true, null],
                    'sources'      => ['list:network', true, null],
                    'ports'        => ['list:port', true, null],
                    'block_others' => ['bool', false, false],
                    'alias_name'   => ['alias_name', false, ''],
                    'description'  => ['text', false, 'Management access'],
                ],
                'sync' => ['aliases', 'rules'],
            ],
            // Security Center (3.89.0): a URL-table alias the firewall refreshes from OPNManager, plus block rules.
            'ip_reputation' => [
                'label'  => 'IP reputation blocking (Security Center)',
                'fields' => [
                    'name'           => ['alias_name', true, null],
                    'feeds'          => ['list:feed', true, null],
                    'direction'      => ['enum:inbound|outbound|both', false, 'inbound'],
                    'wan_interfaces' => ['iface_list', true, null],
                    'lan_interfaces' => ['iface_list', false, []],
                    'mode'           => ['enum:block|monitor', false, 'block'],
                    'log'            => ['bool', false, true],
                    'include_manual' => ['bool', false, true],
                    'update_hours'   => ['enum:1|6|24', false, '6'],
                    // 3.112.0: per-policy minimum confidence (feeds that score entries, such as AbuseIPDB; unscored entries
                    // are kept), and inbound blocking limited to selected internal destinations and services.
                    'min_confidence'   => ['enum:0|25|50|75|90|100', false, '0'],
                    'protect_networks' => ['list:network', false, []],
                    'ports'            => ['list:port', false, []],
                    'protocol'         => ['enum:tcp|udp|tcp/udp', false, 'tcp/udp'],
                    'description'    => ['text', false, 'IP reputation'],
                ],
                'sync' => ['aliases', 'rules'],
            ],
            // Security Center (3.90.0): country allow or block list as a URL-table alias plus one rule.
            'geo_restriction' => [
                'label'  => 'Geographic restriction (Security Center)',
                'fields' => [
                    'name'        => ['alias_name', true, null],
                    'mode'        => ['enum:allow|block', false, 'allow'],
                    'countries'   => ['list:country', false, []],   // required unless vpn_only (checked when planning)
                    'direction'   => ['enum:inbound|outbound', false, 'inbound'],
                    'interfaces'  => ['iface_list', true, null],
                    'ports'       => ['list:port', false, []],
                    // 3.113.0: the protected public address or internal system, sources always allowed, and "reachable
                    // over VPN only" (every internet source blocked for the service, trusted networks excepted).
                    'destinations'     => ['list:network', false, []],
                    'trusted_networks' => ['list:network', false, []],
                    'vpn_only'         => ['bool', false, false],
                    'protocol'    => ['enum:any|tcp|udp|tcp/udp', false, 'any'],
                    'monitor'     => ['bool', false, false],
                    'log'         => ['bool', false, true],
                    'update_hours' => ['enum:6|24', false, '24'],
                    'purpose'     => ['text', true, null],
                    'owner'       => ['text', false, ''],
                    'review_date' => ['text', false, ''],
                    'description' => ['text', false, 'Geographic restriction'],
                ],
                'sync' => ['aliases', 'rules'],
            ],
            // VPN Manager (3.95.0): a WireGuard remote-access server, its clients and the two rules it needs. Only the
            // VPN remote-access service writes this component (internal: not offered in the template editor), and it
            // renders only in the template and on the firewall its server belongs to. Keys are not in the content:
            // the server's private key and the preshared keys are read, encrypted, from vpn_wg_* at plan time.
            'wireguard_remote_access' => [
                'label'    => 'WireGuard remote access (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'server_id'         => ['int', true, null],
                    'name'              => ['text', true, null],
                    'listen_port'       => ['port', true, null],
                    'tunnel_cidr'       => ['cidr', true, null],
                    'endpoint_host'     => ['host', true, null],
                    'peer_dns'          => ['text', false, ''],
                    'access_mode'       => ['enum:full|split', false, 'split'],
                    'allowed_networks'  => ['list:network', false, []],
                    'wan_interface'     => ['interface', false, 'wan'],
                    'keepalive'         => ['int', false, 25],
                    'server_public_key' => ['text', true, null],
                    'peers'             => ['wg_peers', false, []],
                    'removed'           => ['bool', false, false],
                ],
                'sync' => ['wireguard', 'aliases', 'rules'],
            ],
            // VPN Manager (3.96.0): one WireGuard site-to-site link. The same content is deployed to both firewalls and
            // each renders its own side; internal, written only by the VPN site-to-site service.
            'wireguard_site_to_site' => [
                'label'    => 'WireGuard site-to-site link (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'link_id'         => ['int', true, null],
                    'name'            => ['text', true, null],
                    'tunnel_cidr'     => ['cidr', true, null],
                    'keepalive'       => ['int', false, 25],
                    'a_firewall_id'   => ['int', true, null],
                    'a_port'          => ['port', true, null],
                    'a_endpoint'      => ['host', true, null],
                    'a_wan_interface' => ['interface', false, 'wan'],
                    'a_networks'      => ['list:network', true, null],
                    'a_public_key'    => ['text', true, null],
                    'b_firewall_id'   => ['int', true, null],
                    'b_port'          => ['port', true, null],
                    'b_endpoint'      => ['host', true, null],
                    'b_wan_interface' => ['interface', false, 'wan'],
                    'b_networks'      => ['list:network', true, null],
                    'b_public_key'    => ['text', true, null],
                    'removed'         => ['bool', false, false],
                ],
                'sync' => ['wireguard', 'aliases', 'rules'],
            ],
            // VPN Manager (3.101.0): an OpenVPN remote-access server with its CA certificate, server certificate, tls-crypt
            // key, blocked (revoked or reissued) client certificates and two rules. Internal: only the OpenVPN service
            // writes it. Keys are not in the content: they are read, encrypted, from vpn_ovpn_servers at plan time.
            'openvpn_remote_access' => [
                'label'    => 'OpenVPN remote access (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'server_id'          => ['int', true, null],
                    'name'               => ['text', true, null],
                    'protocol'           => ['enum:udp|tcp', false, 'udp'],
                    'listen_port'        => ['port', true, null],
                    'tunnel_cidr'        => ['cidr', true, null],
                    'endpoint_host'      => ['host', true, null],
                    'peer_dns'           => ['text', false, ''],
                    'dns_domain'         => ['text', false, ''],
                    'access_mode'        => ['enum:full|split', false, 'split'],
                    'allowed_networks'   => ['list:network', false, []],
                    'wan_interface'      => ['interface', false, 'wan'],
                    'auth_servers'       => ['text', false, ''],
                    'server_cert_sha256' => ['text', true, null],
                    'blocked'            => ['cn_list', false, []],
                    'active_serials'     => ['cn_list', false, []],
                    'removed'            => ['bool', false, false],
                ],
                'sync' => ['openvpn', 'certs', 'aliases', 'rules'],
            ],
            // VPN Manager (3.102.0): one IPsec site-to-site link (IKEv2, PSK). Between two managed firewalls the same content is
            // deployed to both and each renders its side; to an outside device only side A is managed. Internal.
            'ipsec_site_to_site' => [
                'label'    => 'IPsec site-to-site link (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'link_id'         => ['int', true, null],
                    'name'            => ['text', true, null],
                    'mode'            => ['enum:managed|external', true, null],
                    'ike_proposal'    => ['text', true, null],
                    'esp_proposal'    => ['text', true, null],
                    'psk_sha256'      => ['text', true, null],
                    'a_firewall_id'   => ['int', true, null],
                    'a_endpoint'      => ['host', true, null],
                    'a_wan_interface' => ['interface', false, 'wan'],
                    'a_networks'      => ['list:network', true, null],
                    'b_firewall_id'   => ['int', false, 0],
                    'b_endpoint'      => ['host', true, null],
                    'b_wan_interface' => ['interface', false, 'wan'],
                    'b_networks'      => ['list:network', true, null],
                    'removed'         => ['bool', false, false],
                ],
                'sync' => ['ipsec', 'aliases', 'rules'],
            ],
            // VPN Manager: an edit of ONE WireGuard peer that was made by hand on the firewall (not by OPNManager), named by
            // its uuid. Sets enabled, name, allowed IPs, endpoint and keepalive; never the keys. Internal: written only
            // by the hand-made VPN service (inc/vpn/hand_made.php) and rendered only on the firewall it names.
            'wireguard_peer_edit' => [
                'label'    => 'Edit of a hand-made WireGuard peer (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'   => ['int', true, null],
                    'peer_uuid'     => ['text', true, null],
                    'pubkey_sha256' => ['text', true, null],
                    'previous_name' => ['text', false, ''],
                    'enabled'       => ['bool', false, true],
                    'name'          => ['text', true, null],
                    'tunneladdress' => ['list:network', true, null],
                    'serveraddress' => ['text', false, ''],
                    'serverport'    => ['text', false, ''],
                    'keepalive'     => ['int', false, 0],
                ],
                'sync' => ['wireguard'],
            ],
            // VPN Manager (3.127.0): ONE new client on a WireGuard instance that was made by hand on the firewall, named by the
            // instance's uuid and key fingerprint. Adds a peer (random version-4 uuid) and attaches it to the instance; the
            // pre-shared key is not in the content: it is read, encrypted, from vpn_hand_made_secrets at plan time.
            // Internal: written only by inc/vpn/hand_made.php (vpn_hm_add_client) and rendered only on the firewall it names.
            'wireguard_peer_add' => [
                'label'    => 'New client on a hand-made WireGuard instance (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'            => ['int', true, null],
                    'instance_uuid'          => ['text', true, null],
                    'instance_pubkey_sha256' => ['text', true, null],
                    'peer_uuid'              => ['text', true, null],
                    'name'                   => ['text', true, null],
                    'pubkey'                 => ['text', true, null],
                    'address'                => ['text', true, null],
                    'psk_secret_id'          => ['int', true, null],
                    'psk_sha256'             => ['text', true, null],
                ],
                'sync' => ['wireguard'],
            ],
            // VPN Manager (3.127.0): ONE user for an IPsec remote-access connection made by hand (EAP-MSCHAPv2): an EAP secret
            // in OPNsense/IPsec/preSharedKeys. The password is not in the content (vpn_hand_made_secrets). Internal: written
            // only by inc/vpn/hand_made_users.php and rendered only on the firewall it names.
            'ipsec_eap_user_add' => [
                'label'    => 'New user on a hand-made IPsec remote-access server (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'   => ['int', true, null],
                    'server_ref'    => ['text', true, null],
                    'fingerprint'   => ['text', true, null],
                    'username'      => ['text', true, null],
                    'entry_uuid'    => ['text', true, null],
                    'secret_id'     => ['int', true, null],
                    'secret_sha256' => ['text', true, null],
                ],
                'sync' => ['ipsec'],
            ],
            // VPN Manager (3.127.0): ONE user for an OpenVPN remote-access instance made by hand: a client certificate signed by
            // the instance's CA (without its key) and/or a local user (no privileges) when the instance signs users in against
            // the Local Database. The password hash is not in the content (vpn_hand_made_secrets). Internal: written only by
            // inc/vpn/hand_made_users.php and rendered only on the firewall it names.
            'openvpn_user_add' => [
                'label'    => 'New user on a hand-made OpenVPN remote-access server (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'   => ['int', true, null],
                    'server_ref'    => ['text', true, null],
                    'fingerprint'   => ['text', true, null],
                    'username'      => ['text', true, null],
                    'user_uuid'     => ['text', false, ''],
                    'uid'           => ['int', false, 0],
                    'secret_id'     => ['int', false, 0],
                    'secret_sha256' => ['text', false, ''],
                    'cert_uuid'     => ['text', false, ''],
                    'cert_refid'    => ['text', false, ''],
                    'cert_pem'      => ['text', false, ''],
                    'ca_ref'        => ['text', false, ''],
                ],
                'sync' => ['users', 'certs'],
            ],
            // VPN Manager: an edit of ONE IPsec tunnel that was made by hand on the firewall (a Swanctl connection by uuid, or a
            // legacy phase 1 by ikeid). Sets enabled, description, remote gateway, the children's networks and optionally a
            // new pre-shared key, which is not in the content: it is read, encrypted, from vpn_hand_made_secrets at plan time.
            // Internal: written only by inc/vpn/hand_made_other.php and rendered only on the firewall it names.
            'ipsec_tunnel_edit' => [
                'label'    => 'Edit of a hand-made IPsec tunnel (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'   => ['int', true, null],
                    'tunnel_ref'    => ['text', true, null],
                    'layout'        => ['enum:mvc|legacy', true, null],
                    'fingerprint'   => ['text', true, null],
                    'previous_name' => ['text', false, ''],
                    'enabled'       => ['bool', false, true],
                    'description'   => ['text', false, ''],
                    'remote_host'   => ['text', false, ''],
                    'children'      => ['json', false, []],
                    'psk_secret_id' => ['int', false, 0],
                    'psk_sha256'    => ['text', false, ''],
                    'psk_ref'       => ['text', false, ''],
                ],
                'sync' => ['ipsec'],
            ],
            // VPN Manager: an edit of ONE OpenVPN instance that was made by hand on the firewall (an MVC instance by uuid, or a
            // legacy openvpn-server/openvpn-client by vpnid). Sets enabled, description, remote host and port, tunnel network and
            // remote networks; never certificates, keys, the listen port or the protocol. Internal, like ipsec_tunnel_edit.
            'openvpn_instance_edit' => [
                'label'    => 'Edit of a hand-made OpenVPN instance (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'     => ['int', true, null],
                    'instance_ref'    => ['text', true, null],
                    'layout'          => ['enum:mvc|legacy', true, null],
                    'fingerprint'     => ['text', true, null],
                    'previous_name'   => ['text', false, ''],
                    'enabled'         => ['bool', false, true],
                    'description'     => ['text', false, ''],
                    'remote_host'     => ['text', false, ''],
                    'remote_port'     => ['text', false, ''],
                    'tunnel_network'  => ['text', false, ''],
                    'remote_networks' => ['list:network', false, []],
                ],
                'sync' => ['openvpn'],
            ],
            // Firewall rule editor (policy.rules_editor): ONE operation (add, edit, toggle, delete, move) on ONE filter rule of
            // the MVC or legacy section, by uuid (or tracker:N). The rule values and placement are nested objects. Internal:
            // written only by inc/rules_editor.php and rendered only on the firewall it names.
            'filter_rule_edit' => [
                'label'    => 'Change to a firewall filter rule (rule editor)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'          => ['int', true, null],
                    'operation'            => ['enum:add|edit|toggle|delete|move', true, null],
                    'section'              => ['enum:mvc|legacy', true, null],
                    'rule_ref'             => ['text', true, null],
                    'fingerprint'          => ['text', false, ''],
                    'previous_description' => ['text', false, ''],
                    'enabled'              => ['bool', false, true],
                    'rule'                 => ['json', false, []],
                    'placement'            => ['json', false, []],
                ],
                'sync' => ['rules'],
            ],
            // VPN Manager: one OpenVPN site-to-site link (TLS with a per-link CA, tls-crypt, tun/p2p over a /30). Side A runs
            // the server instance, side B (a managed firewall, or a device outside OPNManager) the client. The same content
            // is deployed to both managed sides and each renders its role; keys are read, encrypted, at plan time. Internal.
            'openvpn_site_to_site' => [
                'label'    => 'OpenVPN site-to-site link (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'link_id'            => ['int', true, null],
                    'name'               => ['text', true, null],
                    'mode'               => ['enum:managed|external', true, null],
                    'listen_port'        => ['port', true, null],
                    'tunnel_cidr'        => ['cidr', true, null],
                    'client_cn'          => ['text', true, null],
                    'ca_cert_sha256'     => ['text', true, null],
                    'server_cert_sha256' => ['text', true, null],
                    'client_cert_sha256' => ['text', true, null],
                    'a_firewall_id'      => ['int', true, null],
                    'a_endpoint'         => ['host', true, null],
                    'a_wan_interface'    => ['interface', false, 'wan'],
                    'a_networks'         => ['list:network', true, null],
                    'b_firewall_id'      => ['int', false, 0],
                    'b_networks'         => ['list:network', true, null],
                    'removed'            => ['bool', false, false],
                ],
                'sync' => ['openvpn', 'certs', 'aliases', 'rules'],
            ],
            // VPN Manager: IPsec remote access (road warrior) on one firewall: IKEv2, server certificate, users signing in with
            // EAP-MSCHAPv2, a virtual address pool. Internal: only the IPsec remote-access service writes it. The server key
            // and the users' passwords are not in the content: they are read, encrypted, from vpn_ipsec_ra_* at plan time.
            'ipsec_remote_access' => [
                'label'    => 'IPsec remote access (VPN Manager)',
                'internal' => true,
                'fields'   => [
                    'server_id'          => ['int', true, null],
                    'name'               => ['text', true, null],
                    'endpoint_host'      => ['host', true, null],
                    'wan_interface'      => ['interface', false, 'wan'],
                    'pool_cidr'          => ['cidr', true, null],
                    'peer_dns'           => ['text', false, ''],
                    'access_mode'        => ['enum:full|split', false, 'split'],
                    'local_networks'     => ['list:network', false, []],
                    'ike_proposal'       => ['text', true, null],
                    'esp_proposal'       => ['text', true, null],
                    'server_cert_sha256' => ['text', true, null],
                    'users'              => ['cn_list', false, []],
                    'users_fingerprint'  => ['text', true, null],
                    'removed'            => ['bool', false, false],
                ],
                'sync' => ['ipsec', 'certs', 'aliases', 'rules'],
            ],
            // Firewall certificates (roadmap cert.firewall_acme): the os-acme-client plugin's account, validation, restart action,
            // certificate and renewal job for ONE firewall. Internal: written only by inc/cert/firewall_acme.php and rendered
            // only on the firewall it names. DNS provider credentials are not in the content: they are read, encrypted, from
            // firewall_acme_secrets at plan time. No HA sync item is claimed (not verified for the plugin's section).
            'acme_certificate' => [
                'label'    => 'Firewall certificate through ACME (os-acme-client)',
                'internal' => true,
                'fields'   => [
                    'firewall_id'   => ['int', true, null],
                    'environment'   => ['enum:production|staging', false, 'production'],
                    'email'         => ['text', false, ''],
                    'domains'       => ['json', false, []],
                    'validation'    => ['enum:http01|dns01', false, 'http01'],
                    'dns_provider'  => ['text', false, ''],
                    'dns_sleep'     => ['int', false, 0],
                    'secret_id'     => ['int', false, 0],
                    'secret_sha256' => ['text', false, ''],
                    'key_type'      => ['enum:ec256|ec384|rsa2048|rsa4096', false, 'ec256'],
                    'renew_days'    => ['int', false, 60],
                    'restart_gui'   => ['bool', false, false],
                    'removed'       => ['bool', false, false],
                ],
                'sync' => [],
            ],
            // Security Center (3.98.0): the pf table emergency blocks are added to at runtime (an OPNsense "external"
            // alias), and the rules that block it in both directions. Entries are never part of the configuration.
            'emergency_table' => [
                'label'  => 'Emergency blocking table (Security Center)',
                'fields' => [
                    'wan_interfaces' => ['iface_list', true, null],
                    'lan_interfaces' => ['iface_list', false, []],
                    'log'            => ['bool', false, true],
                ],
                'sync' => ['aliases', 'rules'],
            ],
            // Security Center (3.106.0): one Unbound DNS blocklist policy (OPNsense 25.7+ dnsbl/blocklist). Lists the firewall
            // downloads directly from their publishers (OPNsense's own catalogue), OPNManager domain feeds served by URL,
            // and domains to block or allow. Applies to the clients in source_nets, or to every client when empty.
            'dns_blocklist' => [
                'label'  => 'DNS filtering (Security Center)',
                'fields' => [
                    'lists'         => ['list:dnsbl_list', false, []],
                    'feeds'         => ['list:feed', false, []],
                    'block_domains' => ['list:domain', false, []],
                    'allow_domains' => ['list:domain', false, []],
                    'source_nets'   => ['list:network', false, []],
                    'nxdomain'      => ['bool', false, false],
                    'description'   => ['text', false, 'Security Center DNS filtering'],
                ],
                'sync' => ['dnsresolver'],
            ],
            // Security Center (3.106.0): switch off the UPnP plugin (os-upnp: installedpackages/miniupnpd/config/enable). Removing
            // the component does not switch UPnP back on.
            'upnp_disable' => [
                'label'  => 'Turn off UPnP (Security Center)',
                'fields' => [
                    'description' => ['text', false, 'Turn off UPnP'],
                ],
                'sync' => [],
            ],
            'remote_syslog' => [
                'label'  => 'Remote syslog destination',
                'fields' => [
                    'host'      => ['host', true, null],
                    'port'      => ['port', false, '514'],
                    'transport' => ['enum:udp4|tcp4', false, 'udp4'],
                ],
                'sync' => ['syslog'],
            ],
        ];
    }
}

if (!function_exists('policy_variable_types')) {
    /** Typed variables. Each must validate before a plan can be queued. */
    function policy_variable_types(): array {
        return [
            'ip'           => 'IP address',
            'cidr'         => 'Network (CIDR, network-aligned)',
            'network'      => 'IP address or CIDR network',
            'host'         => 'IP address or hostname',
            'port'         => 'Port or port range (1-65535, a-b)',
            'protocol'     => 'Protocol (any, tcp, udp, tcp/udp, icmp)',
            'interface'    => 'Logical interface mapping (config interface key, e.g. lan, opt1)',
            'string'       => 'Short text',
            'list:ip'      => 'List of IP addresses',
            'list:cidr'    => 'List of CIDR networks',
            'list:network' => 'List of IP addresses or networks',
            'list:host'    => 'List of hosts',
            'list:port'    => 'List of ports',
        ];
    }
}

if (!function_exists('policy_well_known_variables')) {
    /** The variables the product owner named, offered as a starting point in the editor. */
    function policy_well_known_variables(): array {
        return [
            ['name' => 'lan_subnet',        'type' => 'cidr',         'label' => 'LAN subnet'],
            ['name' => 'guest_subnet',      'type' => 'cidr',         'label' => 'Guest subnet'],
            ['name' => 'management_subnet', 'type' => 'cidr',         'label' => 'Management subnet'],
            ['name' => 'dns_servers',       'type' => 'list:ip',      'label' => 'DNS servers'],
            ['name' => 'ntp_servers',       'type' => 'list:host',    'label' => 'NTP servers'],
            ['name' => 'vpn_networks',      'type' => 'list:cidr',    'label' => 'VPN networks'],
            ['name' => 'wan_interface',     'type' => 'interface',    'label' => 'WAN interface'],
            ['name' => 'lan_interface',     'type' => 'interface',    'label' => 'LAN interface'],
            ['name' => 'guest_interface',   'type' => 'interface',    'label' => 'Guest interface'],
        ];
    }
}

// ---------------------------------------------------------------------------
// Value validation
// ---------------------------------------------------------------------------

if (!function_exists('policy_valid_ip')) {
    function policy_valid_ip(string $v): bool {
        return filter_var($v, FILTER_VALIDATE_IP) !== false;
    }
}

if (!function_exists('policy_valid_cidr')) {
    /**
     * a.b.c.d/n or v6/n, and network-aligned: "10.0.0.1/24" is refused because
     * it is almost always a typo for the gateway address, and a rule built
     * from it would not mean what the operator thinks.
     */
    function policy_valid_cidr(string $v): bool {
        if (!preg_match('#^([0-9a-fA-F:.]+)/(\d{1,3})$#', $v, $m) || !policy_valid_ip($m[1])) {
            return false;
        }
        $bits = (int)$m[2];
        $bin = inet_pton($m[1]);
        $max = strlen($bin) * 8;
        if ($bits > $max) {
            return false;
        }
        for ($i = $bits; $i < $max; $i++) {
            if ((ord($bin[intdiv($i, 8)]) >> (7 - $i % 8)) & 1) {
                return false;
            }
        }
        return true;
    }
}

if (!function_exists('policy_valid_hostname')) {
    function policy_valid_hostname(string $v): bool {
        return strlen($v) <= 253
            && preg_match('/^(?=.*[A-Za-z])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/', $v) === 1;
    }
}

if (!function_exists('policy_valid_port')) {
    /** 1-65535 or an ascending range a-b. */
    function policy_valid_port(string $v): bool {
        if (preg_match('/^\d{1,5}$/', $v)) {
            return (int)$v >= 1 && (int)$v <= 65535;
        }
        if (preg_match('/^(\d{1,5})-(\d{1,5})$/', $v, $m)) {
            return (int)$m[1] >= 1 && (int)$m[2] <= 65535 && (int)$m[1] < (int)$m[2];
        }
        return false;
    }
}

if (!function_exists('policy_valid_alias_name')) {
    /** Both products: letters, digits, underscore; starts with a letter; at most 31. */
    function policy_valid_alias_name(string $v): bool {
        return preg_match('/^[A-Za-z][A-Za-z0-9_]{0,30}$/', $v) === 1;
    }
}

if (!function_exists('policy_valid_iface_key')) {
    /** A config.xml interface key: wan, lan, optN, or a group/vpn name. */
    function policy_valid_iface_key(string $v): bool {
        return preg_match('/^[a-z][a-z0-9_]{0,31}$/', $v) === 1;
    }
}

if (!function_exists('policy_validate_value')) {
    /**
     * Validate one variable value against its type.
     *
     * @param mixed $value
     * @return array{ok:bool, error:string, value:mixed} value is normalized
     */
    function policy_validate_value(string $type, $value): array {
        $bad = fn(string $e) => ['ok' => false, 'error' => $e, 'value' => null];

        if (str_starts_with($type, 'list:')) {
            if (is_string($value)) {
                $value = preg_split('/[\s,]+/', trim($value), -1, PREG_SPLIT_NO_EMPTY);
            }
            if (!is_array($value) || !$value) {
                return $bad('must be a non-empty list');
            }
            if (count($value) > 64) {
                return $bad('at most 64 entries');
            }
            $out = [];
            foreach (array_values($value) as $i => $item) {
                $r = policy_validate_value(substr($type, 5), $item);
                if (!$r['ok']) {
                    return $bad('entry ' . ($i + 1) . ': ' . $r['error']);
                }
                $out[] = $r['value'];
            }
            return ['ok' => true, 'error' => '', 'value' => array_values(array_unique($out))];
        }

        if (!is_scalar($value)) {
            return $bad('must be a single value');
        }
        $v = trim((string)$value);
        if ($v === '') {
            return $bad('is empty');
        }

        return match ($type) {
            'ip'        => policy_valid_ip($v) ? ['ok' => true, 'error' => '', 'value' => $v] : $bad("'{$v}' is not an IP address"),
            'cidr'      => policy_valid_cidr($v) ? ['ok' => true, 'error' => '', 'value' => strtolower($v)]
                           : $bad("'{$v}' is not a network-aligned CIDR"),
            'network'   => (policy_valid_ip($v) || policy_valid_cidr($v)) ? ['ok' => true, 'error' => '', 'value' => strtolower($v)]
                           : $bad("'{$v}' is not an IP address or network-aligned CIDR"),
            'host'      => (policy_valid_ip($v) || policy_valid_hostname($v)) ? ['ok' => true, 'error' => '', 'value' => strtolower($v)]
                           : $bad("'{$v}' is not an IP address or hostname"),
            'port'      => policy_valid_port($v) ? ['ok' => true, 'error' => '', 'value' => $v] : $bad("'{$v}' is not a port or port range"),
            'protocol'  => in_array(strtolower($v), ['any', 'tcp', 'udp', 'tcp/udp', 'icmp'], true)
                           ? ['ok' => true, 'error' => '', 'value' => strtolower($v)] : $bad("'{$v}' is not a supported protocol"),
            'interface' => policy_valid_iface_key($v) ? ['ok' => true, 'error' => '', 'value' => $v]
                           : $bad("'{$v}' is not an interface key"),
            'string'    => (strlen($v) <= 255 && !preg_match('/[\x00-\x1f<>]/', $v))
                           ? ['ok' => true, 'error' => '', 'value' => $v] : $bad('is not acceptable text'),
            default     => $bad("unknown type {$type}"),
        };
    }
}

// ---------------------------------------------------------------------------
// Content validation (structure only; values are checked after substitution)
// ---------------------------------------------------------------------------

if (!function_exists('policy_canonical_json')) {
    /** Key-sorted JSON so the same content always hashes the same. */
    function policy_canonical_json($data): string {
        $sort = function ($v) use (&$sort) {
            if (is_array($v)) {
                if (array_keys($v) !== range(0, count($v) - 1)) {
                    ksort($v);
                }
                return array_map($sort, $v);
            }
            return $v;
        };
        return json_encode($sort($data), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}

if (!function_exists('policy_validate_content')) {
    /**
     * Validate a revision's content: declared variables and components.
     *
     * @param mixed $content decoded JSON
     * @return array{ok:bool, errors:string[], content:array}
     */
    function policy_validate_content($content): array {
        $errors = [];
        if (!is_array($content)) {
            return ['ok' => false, 'errors' => ['Content must be a JSON object'], 'content' => []];
        }
        $vars = $content['variables'] ?? [];
        $comps = $content['components'] ?? [];
        if (!is_array($vars) || !is_array($comps)) {
            return ['ok' => false, 'errors' => ['variables and components must be lists'], 'content' => []];
        }

        $types = policy_variable_types();
        $declared = [];
        $cleanVars = [];
        foreach ($vars as $i => $v) {
            $name = (string)($v['name'] ?? '');
            $type = (string)($v['type'] ?? '');
            if (!preg_match('/^[a-z][a-z0-9_]{0,63}$/', $name)) {
                $errors[] = "Variable #" . ($i + 1) . ": invalid name";
                continue;
            }
            if (!isset($types[$type])) {
                $errors[] = "Variable {$name}: unknown type '{$type}'";
                continue;
            }
            if (isset($declared[$name])) {
                $errors[] = "Variable {$name} is declared twice";
                continue;
            }
            $row = ['name' => $name, 'type' => $type, 'required' => (bool)($v['required'] ?? true),
                    'label' => substr((string)($v['label'] ?? $name), 0, 80)];
            if (array_key_exists('default', $v) && $v['default'] !== null && $v['default'] !== '') {
                $d = policy_validate_value($type, $v['default']);
                if (!$d['ok']) {
                    $errors[] = "Variable {$name}: default {$d['error']}";
                } else {
                    $row['default'] = $d['value'];
                }
            }
            $declared[$name] = $type;
            $cleanVars[] = $row;
        }

        $catalog = policy_component_catalog();
        $keys = [];
        $cleanComps = [];
        foreach ($comps as $i => $c) {
            $label = 'Component #' . ($i + 1);
            $key = (string)($c['key'] ?? '');
            $type = (string)($c['type'] ?? '');
            if (!preg_match('/^[a-z][a-z0-9_]{0,47}$/', $key)) {
                $errors[] = "{$label}: key must be lowercase letters, digits, underscore";
                continue;
            }
            $label = "Component {$key}";
            if (isset($keys[$key])) {
                $errors[] = "{$label}: duplicate key";
                continue;
            }
            $keys[$key] = true;
            if (!isset($catalog[$type])) {
                $errors[] = "{$label}: unknown type '{$type}'";
                continue;
            }
            $row = ['key' => $key, 'type' => $type];
            foreach ($catalog[$type]['fields'] as $f => [$ftype, $req, $default]) {
                $has = array_key_exists($f, $c) && $c[$f] !== null && $c[$f] !== '' && $c[$f] !== [];
                if (!$has) {
                    if ($req) {
                        $errors[] = "{$label}: '{$f}' is required";
                    }
                    $row[$f] = $default;
                    continue;
                }
                $row[$f] = $c[$f];
                // References must name declared variables of a compatible type.
                foreach (policy_variable_refs($c[$f]) as $ref) {
                    if (!isset($declared[$ref])) {
                        $errors[] = "{$label}: '{$f}' references undeclared variable {$ref}";
                    }
                }
            }
            foreach (array_keys($c) as $f) {
                if (!in_array($f, ['key', 'type'], true) && !isset($catalog[$type]['fields'][$f])) {
                    $errors[] = "{$label}: unknown field '{$f}'";
                }
            }
            $cleanComps[] = $row;
        }
        if (count($cleanComps) > 200) {
            $errors[] = 'At most 200 components per template';
        }
        $syslog = array_filter($cleanComps, fn($c) => $c['type'] === 'remote_syslog');
        foreach (['dns_servers', 'ntp_servers'] as $single) {
            if (count(array_filter($cleanComps, fn($c) => $c['type'] === $single)) > 1) {
                $errors[] = "Only one {$single} component per template";
            }
        }
        if (count($syslog) > 3) {
            $errors[] = 'At most three remote syslog destinations (pfSense has three slots)';
        }

        return ['ok' => !$errors, 'errors' => $errors,
                'content' => ['variables' => $cleanVars, 'components' => $cleanComps]];
    }
}

if (!function_exists('policy_variable_refs')) {
    /** Variable names referenced as {{name}} anywhere in a value. */
    function policy_variable_refs($value): array {
        $out = [];
        $walk = function ($v) use (&$walk, &$out) {
            if (is_array($v)) {
                foreach ($v as $x) { $walk($x); }
            } elseif (is_string($v) && preg_match_all('/\{\{\s*([a-z][a-z0-9_]*)\s*\}\}/', $v, $m)) {
                foreach ($m[1] as $n) { $out[$n] = true; }
            }
        };
        $walk($value);
        return array_keys($out);
    }
}

if (!function_exists('policy_component_compat')) {
    /**
     * Whether a component can be rendered for a platform family and the
     * dialect its configuration uses.
     *
     * @param array $dialect from policy_config_dialect(): aliases, rules, syslog
     * @return array{supported:bool, reason:string, target:string}
     */
    function policy_component_compat(string $type, string $family, array $dialect = []): array {
        $no = fn(string $r) => ['supported' => false, 'reason' => $r, 'target' => ''];
        if (!in_array($family, ['opnsense', 'pfsense'], true)) {
            return $no('Platform not verified');
        }
        $aliases = $dialect['aliases'] ?? ($family === 'opnsense' ? 'mvc' : 'legacy');
        $rules   = $dialect['rules']   ?? ($family === 'opnsense' ? 'mvc' : 'legacy');
        $syslog  = $dialect['syslog']  ?? ($family === 'opnsense' ? 'mvc' : 'legacy');
        return match ($type) {
            'alias' => ['supported' => true, 'reason' => '',
                        'target' => $aliases === 'mvc' ? 'OPNsense/Firewall/Alias/aliases/alias' : 'aliases/alias'],
            'filter_rule' => ['supported' => true, 'reason' => '',
                        'target' => $rules === 'mvc' ? 'OPNsense/Firewall/Filter/rules/rule' : 'filter/rule'],
            'management_access' => ['supported' => true, 'reason' => '',
                        'target' => 'alias + ' . ($rules === 'mvc' ? 'MVC rule' : 'filter/rule')],
            'geo_restriction' => ['supported' => true, 'reason' => '',
                        'target' => 'URL-table alias + ' . ($rules === 'mvc' ? 'MVC rule' : 'filter/rule')],
            'ip_reputation' => ['supported' => true, 'reason' => '',
                        'target' => 'URL-table alias + ' . ($rules === 'mvc' ? 'MVC rules' : 'filter/rule')],
            // 3.148.3: pfSense keeps its built-in UPnP service at the same path (miniupnpd.inc reads
            // installedpackages/miniupnpd/config/0, "enable" = on).
            'upnp_disable' => ['supported' => true, 'reason' => '', 'target' => 'installedpackages/miniupnpd/config/enable ('
                . ($family === 'opnsense' ? 'os-upnp' : 'pfSense UPnP & NAT-PMP') . ')'],
            'dns_blocklist' => $family !== 'opnsense'
                ? $no('DNS filtering is implemented for OPNsense Unbound only (pfSense uses the pfBlockerNG package)')
                : match ($dialect['dnsbl'] ?? 'multi') {
                    'multi'  => ['supported' => true, 'reason' => '', 'target' => 'OPNsense/unboundplus/dnsbl/blocklist'],
                    'legacy' => $no('This OPNsense has the single DNS blocklist of releases before 25.7; update OPNsense to use DNS filtering'),
                    default  => $no('Unbound DNS is not configured on this firewall'),
                },
            'wireguard_remote_access' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/wireguard (server, clients) + alias + MVC rules']
                : $no('WireGuard remote access is implemented for OPNsense only (pfSense keeps WireGuard in a package with a different configuration)'),
            'wireguard_site_to_site' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/wireguard (server, peer) + aliases + MVC rules']
                : $no('WireGuard site-to-site is implemented for OPNsense only'),
            'openvpn_remote_access' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'ca + cert + OPNsense/OpenVPN (instance, tls-crypt key, overrides) + alias + MVC rules']
                : $no('OpenVPN remote access is implemented for OPNsense only (pfSense keeps OpenVPN in a different configuration layout)'),
            'ipsec_site_to_site' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/Swanctl (connection, local, remote, child) + IPsec pre-shared key + aliases + MVC rule']
                : $no('IPsec links are implemented for OPNsense only (pfSense keeps IPsec in a different configuration layout)'),
            'wireguard_peer_edit' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/wireguard/client (one existing peer, by uuid)']
                : $no('Editing hand-made WireGuard peers is implemented for OPNsense only'),
            'wireguard_peer_add' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/wireguard/client (one new peer) + the peers list of one existing instance']
                : $no('Adding clients to hand-made WireGuard instances is implemented for OPNsense only'),
            'ipsec_eap_user_add' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/IPsec/preSharedKeys (one EAP secret)']
                : $no('Adding users to hand-made IPsec servers is implemented for OPNsense only'),
            'openvpn_user_add' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'a client certificate (root cert, no key) and/or one local user (system/user)']
                : $no('Adding users to hand-made OpenVPN servers is implemented for OPNsense only'),
            'ipsec_tunnel_edit' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/Swanctl (one existing connection, its children and pre-shared key) or ipsec/phase1+phase2']
                : $no('Editing hand-made IPsec tunnels is implemented for OPNsense only'),
            'openvpn_instance_edit' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/OpenVPN/Instances (one existing instance) or openvpn/openvpn-server|openvpn-client']
                : $no('Editing hand-made OpenVPN instances is implemented for OPNsense only'),
            'filter_rule_edit' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'one rule of OPNsense/Firewall/Filter/rules or filter/rule']
                : ['supported' => true, 'reason' => '', 'target' => 'one rule of filter/rule (by tracker)'],   // pfSense since 3.140.0
            'openvpn_site_to_site' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'ca + cert + OPNsense/OpenVPN (instance, tls-crypt key, override) + aliases + MVC rules']
                : $no('OpenVPN links are implemented for OPNsense only (pfSense keeps OpenVPN in a different configuration layout)'),
            'ipsec_remote_access' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'ca + cert + OPNsense/Swanctl (pool, connection, local, remote, child) + IPsec EAP secrets + aliases + MVC rules']
                : $no('IPsec remote access is implemented for OPNsense only (pfSense keeps IPsec in a different configuration layout)'),
            'acme_certificate' => $family === 'opnsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/AcmeClient (account, validation, action, certificate, settings) + cron job (os-acme-client)']
                : $no('Firewall certificates through ACME are implemented for OPNsense (os-acme-client) only; pfSense is not supported'),
            'emergency_table' => match (true) {
                $family === 'opnsense' && $aliases === 'mvc' => ['supported' => true, 'reason' => '', 'target' => 'external alias OPNMGR_EMERGENCY + MVC rules'],
                // 3.146.0: pfSense has no external alias type. An empty host alias gives the rules their table; pfSense
                // empties it on every filter reload, and pfSense agent 1.0.7 puts the unexpired entries back each check-in.
                $family === 'pfsense' && $aliases === 'legacy' => ['supported' => true, 'reason' => '', 'target' => 'empty host alias OPNMGR_EMERGENCY + filter/rule (entries re-applied by the agent)'],
                default => $no('Emergency blocking is not implemented for this platform'),
            },
            'dns_servers' => ['supported' => true, 'reason' => '', 'target' => 'system/dnsserver'],
            'ntp_servers' => ['supported' => true, 'reason' => '', 'target' => 'system/timeservers'],
            'remote_syslog' => $family === 'pfsense'
                ? ['supported' => true, 'reason' => '', 'target' => 'syslog/remoteserver[1-3]']
                : ($syslog === 'mvc'
                    ? ['supported' => true, 'reason' => '', 'target' => 'OPNsense/Syslog/destinations/destination']
                    : $no('This OPNsense configuration has no MVC Syslog section (pre-19.7 layout); not implemented')),
            default => $no("Unknown component {$type}"),
        };
    }
}

// ---------------------------------------------------------------------------
// Templates and revisions
// ---------------------------------------------------------------------------

if (!function_exists('policy_actor')) {
    function policy_actor(): string {
        return (string)($_SESSION['username'] ?? (function_exists('audit_cli_username') ? (audit_cli_username() ?? 'system') : 'system'));
    }
}

if (!function_exists('policy_template_create')) {
    /** @return array{ok:bool, error:string, id:int, revision_id:int} */
    function policy_template_create(string $name, string $description = '', ?array $content = null): array {
        $name = trim($name);
        if ($name === '' || strlen($name) > 128) {
            return ['ok' => false, 'error' => 'Give the template a name (at most 128 characters)', 'id' => 0, 'revision_id' => 0];
        }
        try {
            db()->prepare('INSERT INTO policy_templates (name, description, created_by) VALUES (?,?,?)')
                ->execute([$name, substr($description, 0, 2000) ?: null, policy_actor()]);
        } catch (PDOException $e) {
            return ['ok' => false, 'error' => 'A template with that name already exists', 'id' => 0, 'revision_id' => 0];
        }
        $id = (int)db()->lastInsertId();
        $rev = policy_revision_create_draft($id, $content ?? ['variables' => [], 'components' => []]);
        audit_log('policy.template.create', ['object_type' => 'policy_template', 'object_id' => (string)$id,
            'message' => 'Template created: ' . $name]);
        return ['ok' => true, 'error' => '', 'id' => $id, 'revision_id' => $rev['id']];
    }
}

if (!function_exists('policy_template_get')) {
    function policy_template_get(int $id): ?array {
        $s = db()->prepare('SELECT * FROM policy_templates WHERE id = ?');
        $s->execute([$id]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}

if (!function_exists('policy_template_list')) {
    function policy_template_list(): array {
        return db()->query(
            'SELECT t.*,
                    (SELECT MAX(revision) FROM policy_template_revisions r WHERE r.template_id = t.id) AS latest_revision,
                    (SELECT MAX(revision) FROM policy_template_revisions r WHERE r.template_id = t.id AND r.status = "published") AS published_revision,
                    (SELECT COUNT(*) FROM policy_assignments a WHERE a.template_id = t.id AND a.is_active = 1) AS assignment_count
               FROM policy_templates t ORDER BY t.is_retired, t.name'
        )->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('policy_revision_get')) {
    /** A revision with decoded content and an integrity verdict. */
    function policy_revision_get(int $revisionId): ?array {
        $s = db()->prepare('SELECT * FROM policy_template_revisions WHERE id = ?');
        $s->execute([$revisionId]);
        $r = $s->fetch(PDO::FETCH_ASSOC);
        if (!$r) {
            return null;
        }
        $r['content_decoded'] = json_decode((string)$r['content'], true) ?: ['variables' => [], 'components' => []];
        $r['integrity_ok'] = hash_equals((string)$r['content_hash'], hash('sha256', policy_canonical_json($r['content_decoded'])));
        return $r;
    }
}

if (!function_exists('policy_revisions_for')) {
    function policy_revisions_for(int $templateId): array {
        $s = db()->prepare('SELECT id, template_id, revision, status, content_hash, notes, created_by, created_at,
                                   published_by, published_at, retired_at
                              FROM policy_template_revisions WHERE template_id = ? ORDER BY revision DESC');
        $s->execute([$templateId]);
        return $s->fetchAll(PDO::FETCH_ASSOC);
    }
}

if (!function_exists('policy_revision_create_draft')) {
    /**
     * New draft revision, optionally copied from an existing one. Only one
     * draft per template at a time, so "the draft" is unambiguous.
     *
     * @return array{ok:bool, error:string, id:int}
     */
    function policy_revision_create_draft(int $templateId, ?array $content = null, ?int $fromRevisionId = null): array {
        $s = db()->prepare('SELECT id FROM policy_template_revisions WHERE template_id = ? AND status = "draft"');
        $s->execute([$templateId]);
        if ($existing = $s->fetchColumn()) {
            return ['ok' => false, 'error' => 'This template already has a draft', 'id' => (int)$existing];
        }
        if ($content === null && $fromRevisionId !== null) {
            $from = policy_revision_get($fromRevisionId);
            $content = $from && (int)$from['template_id'] === $templateId ? $from['content_decoded'] : null;
        }
        $content = $content ?? ['variables' => [], 'components' => []];
        $next = db()->prepare('SELECT COALESCE(MAX(revision), 0) + 1 FROM policy_template_revisions WHERE template_id = ?');
        $next->execute([$templateId]);
        $rev = (int)$next->fetchColumn();
        db()->prepare('INSERT INTO policy_template_revisions (template_id, revision, status, content, content_hash, created_by)
                       VALUES (?,?,"draft",?,?,?)')
            ->execute([$templateId, $rev, json_encode($content, JSON_UNESCAPED_SLASHES),
                       hash('sha256', policy_canonical_json($content)), policy_actor()]);
        return ['ok' => true, 'error' => '', 'id' => (int)db()->lastInsertId()];
    }
}

if (!function_exists('policy_revision_update_draft')) {
    /**
     * Replace a draft's content. Published and retired revisions are refused
     * here and nowhere else writes `content`, which is what makes them immutable.
     *
     * @return array{ok:bool, errors:string[]}
     */
    function policy_revision_update_draft(int $revisionId, $content, string $notes = ''): array {
        $rev = policy_revision_get($revisionId);
        if (!$rev) {
            return ['ok' => false, 'errors' => ['Revision not found']];
        }
        if ($rev['status'] !== 'draft') {
            return ['ok' => false, 'errors' => ['Published and retired revisions are immutable; create a new draft']];
        }
        $v = policy_validate_content($content);
        if (!$v['ok']) {
            return ['ok' => false, 'errors' => $v['errors']];
        }
        $stmt = db()->prepare('UPDATE policy_template_revisions SET content = ?, content_hash = ?, notes = ?
                                WHERE id = ? AND status = "draft"');
        $stmt->execute([json_encode($v['content'], JSON_UNESCAPED_SLASHES),
                        hash('sha256', policy_canonical_json($v['content'])),
                        substr($notes, 0, 255) ?: null, $revisionId]);
        audit_log('policy.revision.update', ['object_type' => 'policy_revision', 'object_id' => (string)$revisionId,
            'message' => sprintf('Draft revision %d of template #%d updated', $rev['revision'], $rev['template_id']),
            'metadata' => ['components' => count($v['content']['components']), 'variables' => count($v['content']['variables'])]]);
        return ['ok' => true, 'errors' => []];
    }
}

if (!function_exists('policy_revision_publish')) {
    /** @return array{ok:bool, errors:string[]} */
    function policy_revision_publish(int $revisionId): array {
        $rev = policy_revision_get($revisionId);
        if (!$rev || $rev['status'] !== 'draft') {
            return ['ok' => false, 'errors' => ['Only a draft can be published']];
        }
        $v = policy_validate_content($rev['content_decoded']);
        if (!$v['ok']) {
            return ['ok' => false, 'errors' => $v['errors']];
        }
        if (!$v['content']['components']) {
            return ['ok' => false, 'errors' => ['A template with no components cannot be published']];
        }
        $hash = hash('sha256', policy_canonical_json($v['content']));
        db()->prepare('UPDATE policy_template_revisions
                          SET status = "published", content = ?, content_hash = ?, published_by = ?, published_at = NOW()
                        WHERE id = ? AND status = "draft"')
            ->execute([json_encode($v['content'], JSON_UNESCAPED_SLASHES), $hash, policy_actor(), $revisionId]);
        audit_log('policy.revision.publish', ['object_type' => 'policy_revision', 'object_id' => (string)$revisionId,
            'message' => sprintf('Template #%d revision %d published', $rev['template_id'], $rev['revision']),
            'metadata' => ['content_hash' => $hash]]);
        return ['ok' => true, 'errors' => []];
    }
}

if (!function_exists('policy_revision_retire')) {
    /** Retired revisions can no longer be assigned or deployed; existing assignments are reported as invalid. */
    function policy_revision_retire(int $revisionId): array {
        $stmt = db()->prepare('UPDATE policy_template_revisions SET status = "retired", retired_at = NOW()
                                WHERE id = ? AND status = "published"');
        $stmt->execute([$revisionId]);
        if ($stmt->rowCount() === 0) {
            return ['ok' => false, 'errors' => ['Only a published revision can be retired']];
        }
        audit_log('policy.revision.retire', ['object_type' => 'policy_revision', 'object_id' => (string)$revisionId,
            'message' => 'Template revision retired']);
        return ['ok' => true, 'errors' => []];
    }
}
