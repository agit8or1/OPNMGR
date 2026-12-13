# VPN Manager

Creating and changing VPNs from OPNManager. Everything starts on a firewall's **VPN** tab, which shows the
firewall's tunnels and, below them, the VPN Manager's tools.

| Increment | Status |
|---|---|
| WireGuard remote access (people to a site) | 3.95.0 |
| WireGuard site to site ("Connect two locations") | next |
| Visual designer, OpenVPN and IPsec | later |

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
