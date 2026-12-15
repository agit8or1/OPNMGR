# Separate origin for firewall web UIs

Remote access shows a firewall's own web UI through an on-demand SSH tunnel (`tunnel_proxy.php`). By default that UI
is served on OPNManager's own origin, so script in a firewall's UI runs as OPNManager: a compromised or malicious
firewall could read manager pages and act with the operator's session.

With a **tunnel origin** configured, the firewall UI is served only on a second DNS name:

1. The operator opens a firewall from OPNManager as usual. `tunnel_proxy.php` on the manager checks the login,
   ownership and customer scope as before, then issues a one-time hand-over token (60 seconds, bound to the tunnel
   session, the user and the requested path) and redirects the browser to the tunnel origin.
2. `tunnel_origin_handoff.php` on the tunnel origin redeems the token once and sets a host-only cookie
   `opnmgr_tunnel_<session>` (Secure, HttpOnly, SameSite=Lax) valid while the tunnel session is.
3. `tunnel_proxy.php` on the tunnel origin accepts only that cookie. The manager's session cookie is host-only and is
   never sent there; no manager session is created or written on the tunnel origin.
4. Every other page and API, including agent endpoints, answers **404** on the tunnel origin.

Only SHA-256 hashes of the tokens are stored (`tunnel_origin_tokens`, migration 0063). Hand-overs are audited
(`tunnel.origin.handoff`). A grant stops working when the tunnel session ends or the user is disabled.

## Turning it on

1. Choose a DNS name that is **not** a subdomain sharing cookies with the manager (OPNManager's cookies are host-only,
   so any separate name works), e.g. `fwui.example`, and point it at this server.
2. Give it a TLS certificate and a web server block serving the **same** application root. For nginx, a copy of the
   manager's `server` block with `server_name fwui.example;` and that certificate is enough; the application itself
   refuses everything but the proxy on that name.
3. `php scripts/set_tunnel_origin.php https://fwui.example` (run as the application user). It refuses IP addresses,
   paths and the manager's own host, and warns if the name does not resolve yet.
4. Open a firewall from OPNManager: the address bar should show the tunnel origin.

`php scripts/set_tunnel_origin.php --off` turns it off again; `php scripts/set_tunnel_origin.php` shows the value.

## Status

Built and tested in CI with simulated requests (`tests/tunnel_origin_test.php`). It is off until a DNS name and
certificate exist; it has not been run in production yet.
