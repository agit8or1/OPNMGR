# Security Center

The Security Center is OPNManager's area for threat intelligence and firewall protection. It is being built in
increments; this page describes **what exists now** and lists what does not yet exist.

| Area | Status |
|---|---|
| Security Overview (fleet, feed health, manual entries, recent feed events) | built (3.88.0) |
| Threat intelligence feed engine and Threat Intelligence page | built (3.88.0) |
| Manual block and allow entries | built (3.88.0); stored and explained, **not yet enforced** |
| IP lookup / block explanation | built (3.88.0) for feeds and manual entries; enforcement part pending |
| IP reputation enforcement on firewalls (aliases + rules via policy deployments) | not built: next increment |
| Geographic restrictions, DNS protection, network protections, security profiles, exceptions, emergency blocking, internet exposure and risk score, security reports | not built |
| Blocked-connection statistics (counts, countries, categories) | not built: the agents do not report firewall-log or pf-table data yet |

Nothing in 3.88.0 changes a firewall. Feeds are downloaded, checked and stored on the manager only.

## Threat intelligence feeds

*Security Center › Threat Intelligence* lists every feed with its status, entry count, last success, next refresh,
licensing and (for keyed APIs) quota. Each feed's **Details** row has its settings, Test connection, Refresh now,
the API key field, version history and the refresh history.

### How a refresh works

1. **Download.** HTTPS only, with certificate validation. The host is resolved once and every address checked:
   private, loopback, link-local, CGNAT, multicast and cloud-metadata addresses are refused (SSRF protection), and
   the checked address is pinned so DNS cannot change between the check and the connection. Up to three redirects
   are followed, each to https and each checked again. The body is capped (16 MiB by default); **a larger response
   is an error, never a silently truncated list**. The timeout is `security_feed_timeout_seconds` (60). When a
   dataset exists, the request is conditional (`If-None-Match` / `If-Modified-Since`), so an unchanged feed costs
   one 304.
2. **Parse** with the feed's format (`plain`, `spamhaus_json`, `dshield`, `csv_first`, `abuseipdb_json`,
   `domain_list`, `url_list`). Only the feed's declared data types are accepted: an IPv6 address in an IPv4 feed is
   refused, and **domain and URL feeds stay domains and URLs; they are never turned into address lists**.
3. **Screen.** Every address and network is normalised (`inc/security/net.php`). These are refused and counted:
   - malformed lines and networks with host bits set;
   - default routes, private, unique-local, loopback, link-local, CGNAT, multicast, documentation, benchmarking,
     6to4, NAT64 and other special-use ranges (and any prefix that contains one);
   - prefixes broader than IPv4 /8 or IPv6 /19.
   Allow lists may contain private space (an office network), but never a default route. Entries below the feed's
   confidence minimum are dropped where the provider reports confidence (AbuseIPDB).
4. **Decide.** The result is compared with the active dataset:

   | Result | What happens |
   |---|---|
   | identical | "unchanged"; nothing stored |
   | no usable entries (empty or every line refused) | **rejected**; the active dataset stays in use |
   | more than 20% of lines refused | **rejected** (the format probably changed) |
   | more entries than the feed's maximum | **rejected** |
   | added + removed entries exceed the feed's change limit (50% by default) | **held** for an administrator; the active dataset stays in use |
   | otherwise | new version becomes **active** |

5. **Version.** Every accepted or held download is a numbered version. The newest 10 (`security_feed_versions_kept`)
   are kept; the active version is never removed. **Approve** activates a held version; **Roll back to this**
   re-activates an earlier one. Both are audited.

Failures (network errors, HTTP errors, rate limiting, rejected refreshes) back off exponentially, up to the feed's
normal interval, and are listed in the feed's history. A feed whose last success is older than *Stale after* (72
hours) is **stale**: by default its last-known-good dataset stays in use; choose *Stop using the data* to suspend it
instead. Built-in feeds have a minimum refresh interval that respects the provider's published limits.

Credentials (API keys) are stored encrypted, never shown again, and removed from every error message, history entry
and audit record. A credential in a URL query string is also redacted from errors.

### Built-in feeds and their terms

Every built-in feed ships **disabled**. Enabling one requires an administrator to confirm that the feed's terms
permit their use; the confirmation is recorded. The table summarises what each provider's own pages said when
checked on 2026-12-12. **It is not legal advice.** "Redistribution" means a central server re-serving the data to
many customers' firewalls, which is how enforcement would deliver it.

| Feed | Data | Commercial use | Central redistribution | Notes |
|---|---|---|---|---|
| Spamhaus DROP (IPv4, IPv6) | CIDR | free regardless of business type | not addressed explicitly | Credit The Spamhaus Project in products; keep date and copyright with the data; no Spamhaus name in marketing; at most hourly. EDROP merged into DROP (April 2024). |
| abuse.ch Feodo Tracker | IPv4 | CC0 | CC0 | The provider reports its datasets as currently empty; an empty download is rejected, never applied. |
| Tor exit nodes | IPv4 | CC0 (Tor Metrics) | CC0 | Blocks anonymity-network users, not necessarily attackers. |
| DShield top attackers | IPv4 /24 | "ok … to protect your own company's network" | "Do not resell" | CC BY-NC-SA. |
| Proofpoint ET Open compromised hosts | IPv4 | no licence on the file | unclear | At most hourly. |
| FireHOL level 1 | IPv4/CIDR | inherits its sources | unclear | Includes bogons (refused by OPNManager's screening) and DShield data. |
| AbuseIPDB blacklist | IPv4/IPv6 + confidence | paid plan required | not allowed | API key required; free plan 5 downloads a day; one organisation per account. |

Not built in:

- **URLhaus.** Since 21 October 2026 its exports need an abuse.ch Auth-Key, and commercial use needs a paid
  Spamhaus subscription. A customer with a key can add it as a custom `url_list` or `domain_list` feed.
- **MaxMind GeoLite2.** It needs a licence key, and its EULA restricts disclosure to third parties. It belongs to
  Geographic Restrictions, which is not built.

Where central redistribution is not clearly allowed, enforcement (when built) will need to use the customer's own
credentials or have each firewall fetch the feed directly.

### Custom and customer-specific feeds

*Add a custom feed* takes a name, an https URL, a format, the data types, a category, block or allow, an optional
customer, and the refresh interval. URLs with credentials, plain http and internal addresses are refused. Custom
feeds start disabled. A feed tied to a customer is visible only to users whose scope includes that customer.

## Manual block and allow entries

Operators (`security.lists`) can add an address or CIDR with a mandatory reason, an optional ticket reference and an
optional expiry, globally or for one customer (scoped users: only their customers). Block entries must be public
addresses; allow entries may be private. Entries are revoked, never deleted, and every change is audited. **They are
not pushed to firewalls yet.**

## IP lookup

*Security Center › IP Lookup* explains an address or network:

- which feeds list it, the matching entries and confidence;
- first and last seen across the versions OPNManager keeps;
- whether the listing is in use, and if not, why: feed disabled, stale and suspended, or listed only in earlier
  versions;
- matching manual block and allow entries, with reason, ticket, author and expiry;
- whether it is a special-use range.

The enforcement panel currently says that no IP reputation policy is deployed, because none can be yet.

## Permissions

| Capability | Default roles | Allows |
|---|---|---|
| `security.view` | all | Security Center pages and IP lookup |
| `security.lists` | admin, technician | manual block and allow entries (within customer scope) |
| `security.feeds` | admin | enable/disable, settings, refresh, test, approve/reject/roll back, custom feeds |
| `security.feed_credentials` | admin | set or remove a feed's API key |

## Operations

- Cron: `cron/security_feed_refresh.php` every 15 minutes (in `deploy/opnmanager.cron`); logs to
  `/var/log/opnmgr/security_feed_refresh.log`.
- Settings: `security_feeds_enabled` (1; 0 stops all downloads), `security_feed_timeout_seconds` (60),
  `security_feed_versions_kept` (10).
- Tables (migration 0040): `security_feed_providers`, `security_feed_versions`, `security_feed_events`,
  `security_manual_entries`.
- Tests: `tests/security_feeds_test.php` (simulated feed server; in CI). No feed has been enabled on a production
  installation yet.

## Troubleshooting

| Symptom | Meaning |
|---|---|
| "Update held for review" | The download changed more than the feed's change limit. Compare the counts in the version list, then **Approve** or **Reject**. |
| "refresh rejected: … lines refused: the format may have changed" | The provider returned something else (an error page, a new format). The previous dataset is still in use. The refused-line sample is stored with the version. |
| "rate limited by the provider (HTTP 429)" | Lower the refresh frequency. Keyed APIs show their remaining quota. |
| "this feed needs an API key" | Store the key under the feed's Details (needs `security.feed_credentials`). |
| "Stale: last-known-good in use" | No successful download for longer than *Stale after*. |
