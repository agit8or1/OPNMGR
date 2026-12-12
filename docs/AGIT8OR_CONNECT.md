# Agit8or Connect: connected applications (Clientst0r)

Added in 3.86.0. OPNManager can pair with another application over **Agit8or Connect** (`agit8or-connect/1`,
revision 1.1) and exchange signed events with it. The first peer is **Clientst0r**, using the integration profile
`opnmgr-clientst0r/1`: OPNManager sends its incidents as alerts, and Clientst0r sends ticket status back.

**Status: preview.** The Agit8or Connect protocol has not been independently security-reviewed. OPNManager's
implementation is tested against a simulated Clientst0r built from the same SDK (`tests/agit8or_connect_test.php`).
It has **not** yet been run against a real Clientst0r installation.

Specifications: [agit8or-connect](https://github.com/agit8or1/agit8or-connect) (`docs/PROTOCOL.md`,
`docs/profiles/OPNMGR_CLIENTST0R_1.md`). The PHP SDK and the application catalog are vendored in
`lib/agit8or-connect/` and pinned by hash (`PIN.json`; update with `scripts/update_agit8or_connect.sh`).

## What works today

| Area | Status |
|---|---|
| Pairing, code flow, both directions (we enter the peer's code, or the peer enters ours), SAS comparison, both administrators approve | implemented |
| Customer mapping (tenant grants) at approval and later, history, removal | implemented. Suggestions are exact-name matches and the peer's own grants, always confirmed by an administrator |
| Tokens (`private_key_jwt` + DPoP), endorsed JWKS, Test connection (discovery, token, permissions, customers, signed event) | implemented |
| Alerts: incident opened, updated, acknowledged, escalated, reopened and resolved, sent as `alert.*` with `opnmgr.alert/1` data through the existing routing, outbox, retries, dead letters and maintenance suppression | implemented |
| Inbound Clientst0r ticket events (created, acknowledged, assigned, status, resolved, reopened): the ticket number and status are shown on the incident | implemented |
| Suspend, resume, key rotation (24 h overlap), revoke (with a signed notice to the peer), kill switch | implemented |
| Quick Connect (browser-mediated pairing) | **not yet in OPNManager**. The SDK implements it, and the discovery document advertises `qc-bootstrap/1` only for negotiation. Use the code flow. |
| Firewall inventory, health, VPN status, security posture and drift synchronisation (`opnmgr.firewall.*`, `opnmgr.vpn.status`, …) | **not yet**. Contract defined, no sender yet |
| Alert routing templates (critical only, standard MSP, …) | **not yet**. Use the existing routing rules on the Integrations page |

## Setup

1. **Master key.** `OPNMGR_MASTER_KEY` must be set in `.env`. Connection keys are encrypted with a key derived from
   it.
2. **Expose the routes** (a deliberate decision: they become reachable from the internet). Add to the manager's TLS
   server block, then `nginx -t && systemctl reload nginx`:
   ```nginx
   include /var/www/opnsense/deploy/nginx-agit8or-connect.conf;
   ```
   They answer 404 until Connect is turned on.
3. **Turn on** Agit8or Connect: *Connected Applications* (sidebar) → **Turn on Agit8or Connect**. Optionally enter the
   public address peers should use, if it is not the manager's configured URL.
4. **Pair with Clientst0r**, either way round:
   - **From OPNManager:** in Clientst0r, create a pairing code under *Administration › Integrations › Connected
     Applications*. In OPNManager, choose **Connect Clientst0r**, enter Clientst0r's address and the code, and pick
     the customers to offer for mapping. Their names are shown to the Clientst0r administrator.
   - **From Clientst0r:** in OPNManager choose **Create a pairing code** and enter it, with OPNManager's address, in
     Clientst0r. The code is valid for 10 minutes and works once.
5. **Compare the 8-digit code** both screens show. Approve on both sides only if they match.
6. **Approve here:** choose what Clientst0r may do here (only `events:publish` for ticket events is offered) and map
   customers: for each OPNManager customer, enter Clientst0r's id for it (suggested when the names match exactly).
   Leave a customer empty to keep it unreachable.
7. **Test connection.** All five checks should pass.
8. **Route alerts:** on *Integrations › Routing*, add a rule that sends the incidents you want (by severity, customer,
   type, schedule) to the destination named `Connect: Clientst0r #<id>`. Nothing is sent without a rule.
9. **Send test alert** to check delivery end to end. It goes to the first customer Clientst0r granted.

## How customers are protected

- Every event names the customer by the **sender's own id**: OPNManager sends `cust-5`, Clientst0r sends `org-7`. The
  receiver accepts it only through its tenant grant for **that** connection. An ungranted or unknown customer is
  refused (`403 tenant_not_granted`), and OPNManager never accepts its own id as-is.
- OPNManager sends an alert only for a customer Clientst0r granted to the connection. Unmapped customers are never
  sent, and the connector records the reason.
- A ticket event can only touch an incident of the customer its tenant resolved to.
- A Clientst0r ticket being resolved **never** resolves an OPNManager incident or marks a firewall healthy: it is
  recorded as ticket workflow state on the incident. Acknowledgement and assignment from Clientst0r change the
  incident only if you enable them on the connection's destination (Integrations page, inbound settings).
- Nothing received from Clientst0r triggers a firewall change, reboot, rule change or remote action.

## Security properties

- Ed25519 everywhere. Per-request DPoP proofs bind every access token to the connection key. Client assertions and
  proofs are single use, enforced by a database unique key.
- Events are signed (`Agit8or-Signature`), fresh within ±120 s, de-duplicated by id and ordered by per-subject
  revision. An accepted event is recorded before the 2xx and processed durably. Failures are retried by
  `cron/connect_process_inbound.php`.
- Unknown members in event data are dropped, never stored (PROTOCOL.md §3). Malformed data is refused with 400.
- Outbound requests: HTTPS only, TLS verified, no redirects, no proxies, size-capped. The destination address is
  classified **after DNS resolution**: loopback, link-local, metadata, multicast and reserved are always refused,
  private only with the per-connection "private network" approval. The address is pinned so DNS cannot change it
  mid-request.
- Private keys exist only as `a8ck1` envelopes (AES-256-GCM, bound to their row). Pairing codes are stored only as an
  HMAC. Tokens, assertions, proofs, codes and signatures are never logged.
- Kill switch: every API call is answered 503 and every connection suspended. Releasing it resumes nothing.
- Permissions: `connect.view` (operators), and `connect.manage`, `connect.approve`, `connect.map`, `connect.revoke`
  (administrators). Every action is audited (`connect.*`).
- No `high_risk` or `admin` scopes are offered: OPNManager has no second-administrator approval workflow.

## Troubleshooting

| Symptom | Check |
|---|---|
| Peer says discovery failed | The nginx routes are installed and Connect is on: `curl https://<manager>/.well-known/agit8or-connect` returns JSON. |
| `invalid_pairing_code` | The code is single use and valid for 10 minutes. Five wrong attempts burn every open code (`pairing_locked`): create a new one. |
| SAS codes differ | **Do not approve.** Something sits between the two installations. Reject and investigate. |
| Test: discovery fails "not the one paired" | The address now serves a different installation. Revoke and pair again. |
| Test: token fails | The connection is suspended or revoked on the peer, or the key was rotated there. Check the peer's connection page. |
| Alerts not arriving | Is there a routing rule to the `Connect:` destination? Is the customer mapped and granted by the peer (mapping table, "Peer granted us")? Check the delivery log on the Integrations page. |
| `destination address refused (private)` | The peer resolves to a private address. Approve it with "The address is on a private network" when pairing, only if that is intended. |
| Inbound events failed | Connection card → *Retry failed inbound*. Errors are listed with the reason. |

## Limitations

- Preview protocol, simulated-peer tests only. Live interoperability with Clientst0r is not yet verified.
- Quick Connect, inventory, health, VPN, posture and drift sync, and routing templates are not yet built (see above).
- One active key per connection. Rotation needs the peer to accept a token request signed with the new key.
- The bundled catalog is used read-only. Importing a newer catalog release is not yet offered in the interface.
