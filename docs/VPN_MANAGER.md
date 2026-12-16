# VPN Manager

Creating and changing VPNs from OPNManager. Everything starts on a firewall's **VPN** tab, which shows the
firewall's tunnels and, below them, the VPN Manager's tools.

| Increment | Status |
|---|---|
| WireGuard remote access (people to a site) | 3.95.0 |
| WireGuard site to site ("Connect two locations") | 3.96.0 |
| Visual VPN designer | 3.100.0 |
| OpenVPN remote access | 3.101.0 |
| IPsec site to site (managed pairs and outside devices) | 3.102.0 |

## How a change reaches the firewall

The VPN Manager does not write to firewalls itself. Every change follows the same steps:

1. It is recorded in OPNManager.
2. It becomes a **new published revision** of the firewall's own policy template, named
   `VPN remote access: firewall #<id>` and marked managed by the VPN Manager.
3. A **deployment** is planned for that firewall only.

From there the normal policy pipeline applies (see [POLICY_TEMPLATES.md](POLICY_TEMPLATES.md)):

- **Plan.** Built against the newest backup, which must be recent. The plan lists every object it creates, changes or
  deletes; keys never appear in it.
- **Approve and apply.** An administrator approves (`template.approve`) and applies (`template.apply`). The firewall
  takes a backup first, installs the configuration, and reverts automatically if the change is not confirmed.
- **Verify.** A read-back backup must re-plan to zero changes before the change is confirmed.

**Live apply is still limited to lab firewalls.** The pipeline has not yet been validated on a real device, so it only
applies to firewalls listed in the `policy_apply_lab_firewall_ids` setting. On every other firewall the plan is
preview-only, and the VPN tab and deployment page say so.

The VPN-managed template is **read-only** in the generic template editor, and the WireGuard component is not offered
there.

## WireGuard remote access (3.95.0)

### Setting up

On the VPN tab, *Remote access (WireGuard)* offers a form prefilled from the firewall's newest backup:

| Setting | Suggested |
|---|---|
| UDP port | 51820, or the next port no instance uses |
| Client address pool | `10.66.0.0/24` or the next /24 that overlaps no interface or WireGuard instance |
| Clients connect to | The firewall's WAN address. A DNS name is better if the address can change. |
| What clients reach | *Split tunnel*: the LAN networks found in the configuration. *Full tunnel*: everything, including the internet. |
| DNS for clients | The first LAN interface address |

### What the plan writes on OPNsense

- **`OPNsense/wireguard/server`:** one instance, with:
  - the next free instance number;
  - the first address of the pool;
  - the endpoint and client DNS (used by OPNsense's own client export too).
- **`OPNsense/wireguard/client`:** one peer per client, each with its public key, a preshared key and a /32 address.
- **`general/enabled`:** set to 1.
- **Alias `OPNMGR_WG_RA_<n>`:** the networks clients may reach (split tunnel only).
- **Two rules, at the top:**
  - pass UDP to the firewall itself on the listen port, on the WAN interface;
  - pass from the pool to the alias (or anywhere, for a full tunnel), on the `wireguard` interface group.

Objects are recognised by deterministic UUIDs, and rules and the alias by their `[opnmgr:tpl=...]` marker. Other
WireGuard instances and peers on the firewall are never changed.

**The plan is blocked when:**
- another enabled instance uses the same port;
- the pool overlaps an instance's tunnel network;
- an instance already has the same name;
- an unmanaged peer already uses a client's public key;
- WireGuard has never been configured on the firewall. Its sections do not exist then; open *VPN > WireGuard* once on
  the firewall and save, then take a new backup.

Remote access is **OPNsense only**; pfSense is refused with the reason.

### Clients

- **Add.** Give a name and, optionally, who the client belongs to. OPNManager then:
  - generates the client's keys and a preshared key;
  - takes the next free address;
  - shows the configuration file and a QR code (for the WireGuard phone apps) **once**.

  The client's private key is not stored, logged or kept in the session, and the page is served `no-store`. If the
  configuration is lost, rotate the client.
- **Rotate.** New keys and a new configuration, shown once; same address. The old configuration stops working once the
  change is applied.
- **Revoke.** The client is removed from the firewall once the change is applied, and stays listed as revoked.
- **Last handshake.** Comes from the agent's WireGuard telemetry, matched by public key.
- **Remove remote access.** Deletes the instance, every client, the alias and both rules once applied.

### Keys

| Key | Where it lives |
|---|---|
| Server private key | `vpn_wg_servers.private_key_enc`, encrypted with the installation's master key. It must be written into the firewall's configuration. |
| Preshared keys | `vpn_wg_peers.psk_enc`, encrypted |
| Public keys | Clear (they are public) |
| Client private keys | Nowhere |

Keys are X25519 (libsodium), clamped as `wg genkey` does, and checked against the RFC 7748 test vectors.

At plan time the component only renders if:
- its server belongs to the same template **and** the same firewall;
- the keys in the database still match the public keys in the revision.

So a copied component, or an old revision after a rotation, never renders silently.

### Permissions

| Action | Capability |
|---|---|
| See the VPN tab | `vpn.view` (everyone) |
| Set up, add, rotate, revoke, remove (creates a plan) | `vpn.configure` (administrators, technicians) |
| Approve and apply the deployment | `template.approve`, `template.apply` (administrators) |

Customer scope applies throughout.

### Audit

The following are recorded with the public keys involved, never a private or preshared key:
- `vpn.remote_access.create` and `vpn.remote_access.remove`;
- `vpn.remote_access.client_add`, `client_rotate` and `client_revoke`.

The policy pipeline records its own entries for the revision, deployment, approval and apply.

### Limits

- One remote-access server per firewall.
- IPv4 pools only.
- No per-client network restrictions.
- An existing instance cannot be adopted.
- Never applied to a real firewall yet: tested on the sanitized OPNsense 26.7 configurations in `tests/fixtures/`.

## WireGuard site to site (3.96.0)

*Site-to-site links (WireGuard)* on the VPN tab connects this firewall's networks with another managed OPNsense
firewall in your scope:

1. **Choose the other firewall.** Verified OPNsense only; firewalls already linked to this one are not offered.
2. **Review the settings,** suggested from both firewalls' newest backups:
   - **Link name.**
   - **Transfer network:** a free `/30` from `10.255.0.0/16`. This side takes `.1`, the other side `.2`.
   - **For each side:** the public address (WAN), a UDP port neither firewall uses, the WAN interface, and the networks
     the other site may reach (its LAN networks).
3. **Plan the link.** One template (`VPN link #<id>`, managed by the VPN Manager) is deployed to **both** firewalls in
   **one all-or-nothing deployment**.

The link is listed on both firewalls' VPN tabs, with the other site, both network lists, the last deployment and the
last handshake. Remove it from either side.

### What each side gets

Each firewall renders its own side from the same revision:
- **Instance:** its own key, the transfer address and the UDP port.
- **Peer:** the other side's public key and the shared preshared key. Its allowed IPs are the other side's transfer
  address plus the other side's networks, which OPNsense routes into the tunnel. Its endpoint is the other side's
  public address and port, with keepalive.
- **Aliases:** `OPNMGR_WG_S2S_<id>_LOCAL` and `OPNMGR_WG_S2S_<id>_REMOTE`.
- **Two rules:**
  - pass UDP on the WAN to the firewall on its port;
  - pass from the other site's networks to this site's networks on the `wireguard` group.

### Route safety

**The settings are refused when:**
- networks overlap between the sites;
- a network is a default route;
- the transfer network is not an aligned private `/30`.

**The plan is blocked when a network routed into the tunnel would capture:**
- one of the firewall's own interface networks;
- the manager's addresses (`policy_manager_source_ips`);
- the firewall's own WAN address;
- the other site's endpoint (the tunnel would route itself and never come up);
- a network that another WireGuard peer on that firewall already routes (3.96.1). For example, a hand-made tunnel
  between the same two sites must be removed first, or other networks chosen: two tunnels cannot carry one network.

Remote-access pools are checked the same way against existing peers' routes.

### All-or-nothing deployments

The policy pipeline gained `coordination = all_or_nothing` (also usable by other features). Applying a link:

1. Both firewalls apply **at the same time**, each with the longer recovery window
   `policy_coordinated_window_seconds` (default 1800 s).
2. Each is verified by read-back as usual, then waits as **awaiting peers** instead of confirming.
3. When every firewall is verified **and** each agent reports a WireGuard handshake with the other side's key
   (`link_check`: reported after the apply, and at most 5 minutes old when reported), all confirms are queued.
4. **Roll back together:**
   - if any firewall fails or is rolled back, every other one still applying, verifying or waiting is rolled back;
   - if no handshake arrives by 3 minutes before the earliest recovery deadline, all are rolled back.

   Each device also reverts on its own at its deadline, so a lost manager cannot leave half a link.

The deployment page shows an *All or nothing* banner, and each target's detail says what it is waiting for.

### Limits

- Both sites need a reachable public endpoint. There is no NAT-only side yet.
- IPv4 only.
- One link per pair of firewalls.
- Not applied to a real pair of firewalls yet: tested on the sanitized OPNsense 26.7 fixtures with simulated agents.

## VPN designer (3.100.0)

*Network > VPN designer* connects several sites at once with WireGuard site-to-site links.

1. **Choose a design.**
   - **Point to point:** two firewalls.
   - **Hub and spoke:** a hub linked to each spoke.
   - **Full mesh:** every pair; at least three firewalls.
   - **Partial mesh:** the pairs you pick.
   - **Primary and backup hubs:** every site linked to both hubs.
2. **Preview.** The preview draws the proposed links, with a table that has the same content. For every link it shows
   the transfer network, the ports, and the networks each side offers.
   - Transfer networks and ports are allocated across the whole design, so links never clash with each other.
   - **Conflicts block a link:**
     - two remote sites with overlapping networks behind the same firewall;
     - a network an existing WireGuard peer already routes;
     - overlap with a firewall's own networks;
     - an existing link between the pair;
     - WireGuard never configured on a firewall.
   - **Offline sites are warnings.** The link still rolls back if a site does not check in during the apply window.
3. **Plan the links.** Each link without a conflict becomes its own all-or-nothing site-to-site deployment, made by
   the same service as *Connect two locations*: the same permission (`vpn.configure`), validation, plan, approval and
   rollback. Nothing reaches a firewall until each deployment is approved and applied.

Limits:
- A design makes at most 20 links at a time.
- Spokes reach the hub's networks; spoke-to-spoke traffic through the hub is not routed.
- Health, traffic and diagnostics stay on *VPN topology*.

## VPN client setup

*Network > VPN client setup* (`vpn_clients.php`, needs `vpn.configure`) adds a client in three steps:

1. Pick a firewall. Only firewalls in your customer scope are listed.
2. Pick the VPN. Since 3.127.0 every VPN configured on the firewall is listed, by type (WireGuard, OpenVPN,
   IPsec IKEv2; `inc/vpn/wizard.php`): OPNManager's remote-access servers and WireGuard instances set up on the
   firewall are marked *Add a client*; site-to-site links, OpenVPN and IPsec servers set up on the firewall, disabled
   instances and instances without a key in the backup are listed with the reason no client is added to them here. A
   type with nothing configured says *Not configured on this firewall yet* and links to the firewall's VPN tab, where
   servers are set up; so does a firewall with no VPN at all.
3. Enter the client's details (the same fields as the add-client form on the VPN tab) and submit.

The form posts to the same action page as the VPN tab, so the checks, the published revision and the planned
deployment are the same; the result page shows the configuration once and links back to the wizard. The wizard and
every result page list the official client apps (`inc/vpn/client_apps.php`): WireGuard from wireguard.com/install,
OpenVPN Connect from openvpn.net/client (other OpenVPN clients also work), and for IPsec the client built into Windows,
macOS and iOS, strongSwan on Android and strongSwan or NetworkManager-strongswan on Linux.

### WireGuard set up on the firewall (3.127.0)

Step 2 also offers WireGuard instances that were made by hand on the firewall (read from its newest backup),
labelled *Set up on the firewall*. Left out: disabled instances, OPNManager's own, and site-to-site instances (every
peer has an endpoint); when only a site-to-site instance exists, the page says so.

Step 3 asks for a name (OPNsense's mask: no spaces), the tunnel address (the next free address in the instance's
network is filled in; an instance address without a prefix, as OPNsense allows, counts as its /24), the endpoint
clients connect to (the firewall's host name by default), all traffic or only the firewall's networks (the instance
network and the LAN), and DNS (the instance's client DNS by default). It posts to `vpn_hand_made_client.php`, which:

- creates the client's keys and a pre-shared key; the pre-shared key is stored encrypted in `vpn_hand_made_secrets`,
  the private key only appears in the configuration shown once (file and QR code);
- publishes a revision of the firewall's hand-made template with one `wireguard_peer_add` component and plans a
  deployment for that firewall.

The component adds one peer (`OPNsense/wireguard/client/clients/client`, random version-4 uuid) and appends its uuid to
the instance's `peers` list. Nothing else changes: not the instance's other fields, other peers, rules or NAT; the
client uses the instance's existing rules like its other peers. At plan time the instance must still exist with the
same public key (otherwise the configuration would not connect), the pre-shared key must be the stored one, and the
address must still be free. Once applied, the client is an ordinary hand-made peer: the VPN tab lists it and can
edit or disable it.

### OpenVPN and IPsec set up on the firewall (3.127.0)

Remote-access servers set up by hand on the firewall take users too (`inc/vpn/hand_made_users.php`, planner
`inc/policy/render_vpn_users.php`, page `vpn_hand_made_user.php`). Step 3 asks for a user name and the address
clients connect to.

- **IPsec** (a Swanctl connection that accepts any remote address and signs clients in with EAP-MSCHAPv2): one EAP
  secret in `OPNsense/IPsec/preSharedKeys` with a generated password, shown once with the client settings and the CA
  certificate (public). EAP secrets are global on OPNsense: the user can sign in to every EAP-MSCHAPv2 connection on
  the firewall, as with a user added on the firewall's pre-shared keys page. Not supported here (listed with the
  reason): EAP-RADIUS, certificate or PSK sign-in, legacy phase 1 mobile setups.
- **OpenVPN** (an instance with role server and no remote networks): when it requires a client certificate, one is
  issued (CN = user name) and signed with the instance's CA, whose private key is read from the newest backup for
  this signature only; the certificate goes to the firewall without its key, the key is in the profile only. When it
  signs users in against the Local Database, a local user is created with no privileges and no shell, its bcrypt hash
  stored encrypted for the planner and the password shown once. The profile has the CA, the certificate and key, the
  TLS key (tls-crypt or tls-auth) and the instance's ciphers and digest. Not supported here (listed with the reason):
  users in RADIUS or LDAP, a CA without its key on the firewall, a group requirement, legacy OpenVPN servers.

The planner refuses a server that is gone or whose sign-in settings changed since the user was made (fingerprint),
and blocks a user name or user id taken in the meantime. Nothing else changes. Neither kind has been run on a real
firewall yet: both maintainer firewalls have no OpenVPN or IPsec remote access.

## OpenVPN remote access (3.101.0)

Set up on a firewall's **VPN** tab, under *Remote access (OpenVPN)*, beside WireGuard. Use it when devices or
policies need OpenVPN, or when people should also sign in with a user name, a password and a one-time code.

### What OPNManager creates

| On the firewall | Where in the configuration |
|---|---|
| The server's certificate authority, **without its private key** | `<ca>` |
| The server certificate and key | `<cert>` |
| A tls-crypt key | `OPNsense/OpenVPN/StaticKeys` |
| One instance: server, tun, subnet topology, client certificates required, AES-256-GCM / ChaCha20-Poly1305 | `OPNsense/OpenVPN/Instances` |
| A block for every revoked or reissued certificate | `OPNsense/OpenVPN/Overwrites` (client-specific override, *block*) |
| The networks clients may reach, and two rules (the WAN port; the OpenVPN group to those networks) | alias and filter rules |

- **The CA's private key stays in OPNManager, encrypted.** It signs client certificates here; the firewall only
  needs the CA certificate to check them.
- **Placement.** OPNsense's empty `<ca/>` placeholder is replaced. Other CAs, certificates, instances and overrides
  are only read, to avoid port, network and identifier collisions.

### Clients

- **Adding a client** shows a `.ovpn` profile **once**, with the CA, certificate, private key and tls-crypt key
  inline. The private key is never stored or logged.
- **An optional expiry date** becomes the certificate's end of validity, so the server enforces it even if
  OPNManager is unreachable.
- **Optional second sign-in step.** Tick one or more authentication servers configured on the firewall: LDAP or
  Active Directory, RADIUS (for example Entra ID through NPS), or a one-time-password server for MFA. Clients then
  also enter a user name and password. The certificate is always required.
- **Revoke** blocks the client's certificate name. **Reissue**, for a lost device, issues a certificate with a new
  name and blocks the old one. Both take effect once the change is applied.

### Not built

- Certificate revocation lists (blocking is by certificate name).
- Fixed client addresses.
- Per-client connection and bandwidth statistics (the server's status comes from telemetry).
- pfSense support.

**Validation:** the configuration follows OPNsense's model definitions (OpenVPN 1.0.1, Trust 1.0.0) and has been
tested against sanitized 26.7 configurations only. Applying it on production firewalls stays limited to lab firewalls
until it is validated on a real device.


## IPsec site to site (3.102.0)

Set up on a firewall's **VPN** tab, under *Site-to-site links (IPsec)*. Use it to connect two OPNsense firewalls when
IPsec is required, or to connect one managed firewall to a device outside OPNManager: a cloud VPN gateway, a
partner's router, another vendor's firewall.

1. Choose the other side: another verified OPNsense firewall in your scope, or *a device outside OPNManager*.
2. Check the suggested settings (both endpoints and both sites' networks, from the latest backups) and pick an
   encryption set:
   - **Modern**: IKEv2, AES-256-GCM, Curve25519 (`aes256gcm16-sha256-x25519` / `aes256gcm16-x25519`);
   - **Compatible**: IKEv2, AES-256, SHA-256, DH group 14 (`aes256-sha256-modp2048`), for devices that lack GCM or
     Curve25519.
3. Review and approve the change in Policies. A link between two managed firewalls is one *all or nothing*
   deployment: both sides apply, both are read back, and both agents must report the IPsec connection up before
   the deadline, or both roll back.

### What each side gets

| On the firewall | Where in the configuration |
|---|---|
| A connection: IKEv2, the other endpoint as remote address, dead peer detection | `OPNsense/Swanctl/Connections` |
| Local and remote authentication by pre-shared key; the identities are the two endpoints | `OPNsense/Swanctl/locals`, `remotes` |
| One child: tunnel mode, this site's networks to the other site's networks | `OPNsense/Swanctl/children` |
| The pre-shared key for that pair of identities | `OPNsense/IPsec/preSharedKeys` |
| IPsec switched on, if it was off | `OPNsense/IPsec/general` |
| Aliases of both sites' networks and a rule allowing them on the IPsec interface | aliases, filter rules (enc0) |

Between two managed firewalls, one side starts the connection and the other waits for it (*trap*), so the two never
race each other. Towards an outside device the managed side always starts it.

### The key

The key (32 random bytes, 43 characters) is generated by OPNManager and stored encrypted. For a device outside OPNManager it is shown
**once**, with the settings to enter on that device (its identity, the endpoints, the networks and the proposals);
the page is not cached. Removing the link deletes exactly the objects OPNManager created.

### What stops a plan

- OPNsense's automatic IPsec rules are disabled (*VPN > IPsec > Advanced settings*), so IKE and ESP would be dropped.
- A legacy IPsec tunnel or an existing connection on the firewall already reaches the same endpoint.
- The other site's networks overlap one of this firewall's interfaces, contain the other endpoint (the tunnel would
  route itself), or are already a remote network of another IPsec child.
- A pre-shared key already exists for the same pair of identities.
- The configuration has no Swanctl section (OPNsense before 23.1).

### Limits

- Pre-shared keys only; certificate authentication is not built.
- One child per link (all networks in one traffic selector pair); no routed (VTI) tunnels.
- Status comes from the agent's IPsec telemetry; there are no per-tunnel traffic statistics.
- pfSense is not supported.

**Validation:** written against OPNsense's Swanctl 1.0.0 and IPsec model definitions and tested against sanitized
26.7 configurations with simulated agents. It has not been applied to a real firewall, so applying it on production
firewalls stays limited to lab firewalls until it is validated on a real device.


## Tunnel-down alerts (3.101.1)

Every tunnel on a firewall's **VPN** tab has an *Alert if down* switch. Users with `alert.manage` can change it, and
changes are audited. Without a choice for the tunnel, the alert is decided in this order:

1. a firewall-wide setting for *VPN tunnel down* (firewall page, alert settings);
2. the default for the tunnel's kind: **site-to-site on**, including links to third parties, and **client remote
   access off**, since phones and laptops disconnect all the time;
3. tunnels whose kind cannot be told are treated like clients, off, until you switch them on or classify them
   as site-to-site (3.101.4).

The kind comes from the VPN model, where an operator's classification wins over what the configuration suggests.
*use default* removes the tunnel's own choice.

Only monitored tunnels (alert on) count as *VPN down* on the dashboard, the health page and the VPN tab. Other down
tunnels are shown as *down, not monitored*: an offline phone or laptop is normal.


## Added in 3.116.0

All three are on each firewall's VPN tab, need `vpn.configure`, and go through the reviewed policy pipeline (plan,
approval, apply with backup and rollback). None has been run on a real firewall yet.

- **IPsec remote access** (mobile clients): IKEv2 with a server certificate and username/password (EAP-MSCHAPv2),
  an address pool with DNS, split or full tunnel, WAN rules for UDP 500/4500. Passwords are generated and shown once.
  Full tunnel needs a manual outbound NAT rule for the pool (the plan says so).
- **OpenVPN site-to-site**: server instance on one side, client on the other managed firewall or an outside device
  (profile shown once); per-link CA, tls-crypt, p2p /30, routes both ways. UDP and IPv4 only; not yet drawn by the
  designer or topology pages.
- **Editing hand-made WireGuard peers**: enabled, name, allowed IPs, endpoint and keepalive of a peer made by hand on
  the firewall. Keys are never touched; OPNManager's own peers are excluded. Hand-made IPsec and OpenVPN tunnels are
  edited from their own section (below, roadmap `vpn.hand_made_other`).

IPsec site-to-site links now write their own WAN rules for IKE and NAT-T and force UDP encapsulation: OPNsense's
automatic IPsec WAN rules do not cover Swanctl connections.


## Editing hand-made IPsec and OpenVPN tunnels

Roadmap `vpn.hand_made_other`. The firewall's **VPN** tab lists the IPsec tunnels and OpenVPN instances that were set
up by hand on the firewall, read from its newest configuration backup, with an **Edit** action for users with
`vpn.configure` (customer scope applies, as everywhere). OPNManager's own tunnels (deterministic version-5 uuids) are
not listed; they change from their own sections. OPNManager never writes the legacy sections, so every legacy tunnel
there counts as hand-made.

| Found in the backup | What can be edited |
| --- | --- |
| IPsec, `OPNsense/Swanctl` (connection, locals, remotes, children) | enabled, description, remote gateway (`remote_addrs`, when it is a single address or name), each child's local and remote networks (`local_ts`, `remote_ts`), a new pre-shared key (`OPNsense/IPsec/preSharedKeys`, the one entry for the connection's pair of identities) |
| IPsec, legacy `ipsec/phase1` + `phase2` | enabled (`disabled`), description, remote gateway, each tunnel-mode phase 2's local and remote network when it is a network or address (an interface subnet such as *lan subnet* is shown, not editable; one network per side), a new pre-shared key (`pre-shared-key`) |
| OpenVPN, `OPNsense/OpenVPN/Instances` | enabled, description, remote host and port (clients with one server), tunnel network (`server`, server role), remote networks (`route`) |
| OpenVPN, legacy `openvpn/openvpn-server`, `openvpn-client` | enabled (`disable`), description, server address and port (clients), tunnel network, remote networks |

Never changed: identities, authentication methods, proposals, certificates and certificate authorities, OpenVPN
static keys, listen ports and protocols (a hand-made tunnel usually has a hand-made WAN rule for its port, which
OPNManager would not move with it), other tunnels, rules and aliases.

### How an edit is made

1. The form is filled from the newest backup. **Preview the changes** validates the edit by running the planner on a
   copy of that backup and shows each changed field before and after; nothing is saved.
2. **Plan the edit** stores a new revision of the firewall's hand-made template (the one WireGuard peer edits use,
   `managed_by = 'vpn_hand_made'`) with one `ipsec_tunnel_edit` or `openvpn_instance_edit` component, and a
   deployment for that firewall only. Each edit is its own revision; an earlier edit is not re-applied.
3. The deployment goes through the normal pipeline: plan against the newest backup, approval (an edit of a hand-made
   tunnel counts as high impact for two-person approval), apply with a fresh backup, automatic rollback and read-back
   verification. Live apply stays limited to lab firewalls until the feature is validated on a real device.

### What stops an edit

At plan time the planner refuses when the tunnel is no longer in the backup, was created by OPNManager, belongs to
another firewall, or when what identifies it changed after the edit was made (IPsec: identities, authentication,
the set of children or phase 2 entries; OpenVPN: role, certificate and CA references, static key, vpnid). A network
that is added is blocked when it is a default route, overlaps one of this firewall's interface networks, overlaps a
network another tunnel already routes (WireGuard peers, IPsec children and phase 2 entries, OpenVPN routes), contains
the manager's or the WAN address, or contains the tunnel's own remote gateway. Networks that were already there are
kept. A new remote gateway that another enabled IPsec tunnel already uses is blocked; when the other side's identity
is still the old gateway address, the plan warns that it may need changing on the firewall. An OpenVPN tunnel network
must be IPv4, /16 to /30, and may not overlap this firewall's networks or another OpenVPN tunnel network.

### The pre-shared key

A new IPsec pre-shared key is typed twice by the operator (20 to 128 printable characters), because the other side
needs the same key. It is stored encrypted in `vpn_hand_made_secrets` (migration 0066); the revision holds only the
row's id and the SHA-256 of the encrypted value, and the planner decrypts it while rendering the configuration. A row
changed after the edit is refused. The key is never shown again: not after a preview or a failed submit, not in the
plan (the change is shown as *(hidden) -> (new key)*), not on the deployment page and not in the audit log. Only
tunnels that authenticate with a pre-shared key, and (Swanctl) have exactly one key entry for their identities, offer
this field.

### Limits

- OPNsense only; pfSense is refused.
- Identities are not edited: if the other side identifies itself by its address and the gateway changes, change the
  identity on the firewall as well.
- Child (phase 2) entries cannot be added or removed, and a legacy phase 2 keeps one network per side.
- An OpenVPN client with several remote servers, or a server's listen port, cannot be changed here.
- Written against OPNsense's Swanctl, IPsec and OpenVPN models and tested against a synthetic configuration built
  from the sanitized 26.7 fixture (`tests/vpn_hand_made_other_test.php`). It has not been applied to a real firewall.
