# m0nitor connector

[m0nitor](https://github.com/agit8or1/m0nitor) is a self-hosted traffic and security monitor for firewalls
(NetFlow/IPFIX/sFlow, syslog, IDS). The connector turns its findings into OPNManager incidents on the managed
firewall they belong to, and puts a link to that firewall's view in m0nitor on the firewall page.

Off until configured: nothing happens until an administrator creates a destination of type **m0nitor**, sets up
the webhook channel in m0nitor, and links firewalls.

## What m0nitor offers, and what is built on it

Checked against m0nitor's source (`app/netmon/notify.py`, `app/netmon/web.py`, `docs/api.md`, `docs/alerting.md`,
`config.example.yaml`, `docs/ROADMAP.md`):

| m0nitor interface | Used for |
|---|---|
| Notification channel **Generic webhook (JSON, HMAC-signed)**: `POST` of `json.dumps(msg)`, header `X-Netmon-Signature: sha256=<hex HMAC-SHA256(secret, raw body)>`, optional fixed `Authorization` header, https only | Findings in (`api/m0nitor_inbound.php`) |
| `GET /netmon/healthz` (no authentication): `{"detector_ok", "last_run", "version", "loops"}`, 503 when the detector is stale | The destination's **Send test** button |
| Site scope query parameter: `/netmon/?site=<site id>` | The link from the firewall page |

Not offered by m0nitor, therefore **not built**:

* **Pushing inventory to m0nitor.** m0nitor has no API to register firewalls, sites or exporters: its sites live in
  its own database and are edited in its UI (*Settings, Firewalls & sites*); `config.yaml` only seeds a fresh install.
  Its roadmap lists "import firewalls and sites from an OPNsense fleet manager" (`int.fleet-sites`) and API tokens
  (`int.api-tokens`) as future items. The mapping between the two is therefore kept on the OPNManager side (below).
* **A timestamp or nonce in the webhook.** The signature covers only the body, and the body has no time. See *Replay*.
* **Finding closure.** m0nitor sends a recovery message only for *health* findings (tunnel down, telemetry stopped,
  and so on). When a security finding is acknowledged or closed in m0nitor, nothing is sent; the incident stays open in
  OPNManager until someone acknowledges or resolves it here.

## Setting it up

1. **Integrations, Add destination, m0nitor.** Enter the m0nitor URL (as you open it in a browser), an HMAC secret
   of at least 16 characters and, optionally, an Authorization header value. Tick *Allow internal endpoint* when
   m0nitor runs on a private address. *Limit to customer* binds the destination to one customer: its findings can then
   only attach to that customer's firewalls. *Send test* fetches `/netmon/healthz`.
2. **In m0nitor: Settings, Notifications**, add a *Generic webhook (JSON, HMAC-signed)* channel. URL:
   `https://<this manager>/api/m0nitor_inbound.php?destination=<id>` (the destination's page shows it), HMAC secret:
   the same value, Authorization header: the same value if you set one. Choose its categories and minimum severity.
   Use m0nitor's test button; the test shows under *Received* on the destination's page.
3. **Firewalls & findings** (from the destination list, `integration_m0nitor.php`): link each managed firewall the
   m0nitor watches. Optional per link: m0nitor's site id (for the link) and match values.

## How a finding finds its firewall

m0nitor's message names an `asset`: an internal host address for traffic findings, m0nitor's device id for device
events (failed logins, configuration change, tunnel or interface down), sometimes nothing. Only **linked** firewalls
are candidates, and only those of the destination's customer when it is bound to one. Per link, the asset matches:

* the firewall's hostname, management address, WAN or LAN address (exact, case-insensitive), or a listed match value;
* an address inside a listed CIDR (for example the firewall's LAN, `192.168.1.0/24`);
* `*` on one link of the destination: everything nothing else matched (useful when the m0nitor watches one firewall).

Exact matches win over CIDR matches, which win over the catch-all. Two firewalls at the same level are ambiguous. A
finding with no match, or an ambiguous one, is recorded as **unmatched** with the reason and raises nothing; it is
matched again if m0nitor sends it again after you fix the links.

A matched finding raises incident type `m0nitor.finding` on that firewall (title `m0nitor: <m0nitor's title>`,
m0nitor's text as detail, rule, asset, confidence and a link to the finding in m0nitor in the metadata). Severity:
m0nitor `info`/`low` become *info*, `medium` becomes *warning*, `high`/`critical` become *critical*. The incident goes
through the normal alerting path: it emits `incident.opened`, so routing rules can forward it to Slack, Teams, email or
a ticketing system, and it can be muted per firewall with the alert policy for *m0nitor finding*. A later message for
the same finding refreshes the same incident; m0nitor's recovery message resolves it.

## Security

* Authentication: the per-destination HMAC secret (and, if configured, the Authorization header value), compared in
  constant time. Every failure answers the same `401 {"ok":false,"error":"unauthorized"}` and is logged with the
  sender's address and reason (*Received* table). Disabled destinations and destinations of other types are refused.
* Body limit 64 KiB (`413`), read without buffering more.
* **Replay.** m0nitor signs no timestamp, so a freshness window cannot be enforced. Instead: every accepted signature
  is recorded for two days (an identical message is answered `200 duplicate` and changes nothing, which also absorbs
  m0nitor's own retries), and each finding id is recorded permanently per destination, so a replayed or re-sent
  finding never reopens an incident that was resolved. A captured message replayed after two days can at most refresh
  an incident that is still open for the same finding.
* Secrets are encrypted at rest with the other destination secrets and never shown again. The m0nitor URL is not a
  secret (it is used for links).
* The only outbound request is the health check, through `integration_http_request()`: DNS resolved once and pinned,
  private and metadata addresses refused unless *Allow internal endpoint* is ticked, no redirects, capped response.
  Links into m0nitor are built from the configured URL, never from a URL in a message.
* Permissions: `integration.view` to look, `integration.manage` (administrators) to link firewalls, CSRF on every form;
  staff scoped to customers see only their customers' destinations, firewalls and findings.

## Files

`inc/integrations/m0nitor.php` (verification, parsing, matching, incidents, links), `inc/integrations/connector_m0nitor.php`
(destination type, Send test), `api/m0nitor_inbound.php`, `integration_m0nitor.php`, the link in `firewall_details.php`,
migration `0088_m0nitor_connector.sql` (`m0nitor_firewall_links`, `m0nitor_findings`, destination type `m0nitor`).
Tests: `tests/m0nitor_connector_test.php` (a local stand-in for m0nitor's health endpoint; webhook bodies in Python's
`json.dumps` format, one of them signed by Python itself).

## Limits

* Not yet used with a real m0nitor instance; the message format and signature were taken from m0nitor's source.
* The nginx configuration must pass `/api/m0nitor_inbound.php` like the other API files, and m0nitor must be able to
  reach the manager over https.
* No outbound inventory (see above). The health check does not take part in the endpoint-address change tracking that
  outbound deliveries use, because it carries no data.
