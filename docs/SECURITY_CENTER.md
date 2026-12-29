# Security Center

The Security Center is OPNManager's area for threat intelligence and firewall protection. This page describes what
exists. Development, test and validation status per item is in [ROADMAP.md](../ROADMAP.md) (items `seccenter.*` and
`policy.*`), which is generated from `docs/roadmap.json` and is the authoritative record; this table only says where
each part is described.

| Area | Since | Section |
|---|---|---|
| Security Overview, threat intelligence feeds, manual block and allow entries, IP lookup | 3.88.0 | below |
| IP reputation blocking (URL-table alias and block rules through policy templates) | 3.89.0 | [IP reputation blocking](#ip-reputation-blocking-3890) |
| Geographic restrictions (DB-IP dataset) | 3.90.0 | [Geographic restrictions](#geographic-restrictions-3900) |
| Security profiles | 3.97.0 | [Security profiles](#security-profiles-3970) |
| Emergency blocking | 3.98.0 | [Emergency blocking](#emergency-blocking-3980) |
| Exposure and risk score | 3.99.0 | [Exposure and risk](#exposure-and-risk-3990) |
| Two-person approval | 3.104.0 | [Two-person approval](#two-person-approval-31040) |
| Exceptions and security reports | 3.105.0 | [Exceptions](#exceptions-31050), [Security reports](#security-reports-31050) |
| DNS filtering and further network protections | 3.106.0 | [DNS filtering](#dns-filtering-31060) |
| Blocked-traffic telemetry (agent 1.9.0+) | 3.107.0 | [Blocked-traffic telemetry](#blocked-traffic-telemetry-31070-agent-190) |
| Known exploited vulnerabilities and EPSS | 3.131.0 | [KEV and EPSS](#known-exploited-vulnerabilities-and-epss-31310) |
| Installation posture of the manager itself (`security_installation.php`) | next release | Security Center > Installation; operator steps in [HARDENING.md](HARDENING.md) |

Every change to a firewall goes through policy templates: the change is planned, approved (optionally by a second
person), applied with a backup first, rolled back automatically if it is not confirmed, and read back. On a platform
or version where a capability is still untested, writes are allowed only on firewalls an administrator designated as
lab devices (`policy_apply_lab_firewall_ids`). How these pushes are trusted and logged:
[UPDATE_TRUST.md](UPDATE_TRUST.md#6-configuration-campaigns-policy-deployments-and-profile-pushes).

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

   A held download does not count as a successful refresh of the active dataset: the feed's *last success* (which
   staleness is measured from) and its conditional-GET validators stay those of the active data, so the next request
   is downloaded and compared again instead of being answered with 304. The same held content is stored once, however
   often it is downloaded again.

5. **Version.** Every accepted or held download is a numbered version. The newest 10 (`security_feed_versions_kept`)
   are kept; the active version is never removed. **Approve** activates a held version; **Roll back to this**
   re-activates an earlier one. Both are audited.

Failures (network errors, HTTP errors, rate limiting, rejected refreshes) back off exponentially, up to the feed's
normal interval, and are listed in the feed's history. A feed whose last success is older than *Stale after* (72
hours) is **stale**: by default its last-known-good dataset stays in use; choose *Stop using the data* to suspend it
instead. Built-in feeds have a minimum refresh interval that respects the provider's published limits. A built-in
feed may ship its own limits where the defaults do not suit it (the NetAPI list, which only covers the last 48 hours,
is stale after 24 hours and then stops being used); they apply when the feed is first added, and an administrator's
later changes are kept.

Credentials (API keys) are stored encrypted, never shown again, and removed from every error message, history entry
and audit record. A credential in a URL query string is also redacted from errors.

### Built-in feeds and their terms

Every built-in feed ships **disabled**. Enabling one requires an administrator to confirm that the feed's terms
permit their use; the confirmation is recorded. The table summarises what each provider's own pages said when
checked on 2026-12-12 (NetAPI: 2026-12-15). **It is not legal advice.** "Redistribution" means a central server re-serving the data to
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
| NetAPI compromised IPs (48 hours) | IPv4 | CC BY 4.0 | CC BY 4.0 | Data by [NetAPI](https://netapi.com/compromised-ips/), CC BY 4.0: credit NetAPI with an active link to that page wherever the data is shown or shared. Addresses that attacked NetAPI's honeypots in the last 48 hours, regenerated hourly; refreshed hourly, stale after 24 hours and then not used. Evaluation: [docs/feeds/NETAPI_EVALUATION.md](feeds/NETAPI_EVALUATION.md). |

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

## Known exploited vulnerabilities and EPSS (3.131.0)

A firewall's vulnerable packages (agent `pkg audit`, see [DASHBOARD.md](DASHBOARD.md)) often name dozens of CVEs, and
most are never exploited. Two public datasets show which ones matter:

- **CISA Known Exploited Vulnerabilities (KEV)**: CVEs that CISA has evidence of being exploited in the wild, with the
  date each was added and whether it is known to be used in ransomware campaigns.
  [catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). A U.S. Government work, not subject to
  copyright in the United States.
- **FIRST EPSS** (Exploit Prediction Scoring System): for every published CVE, the probability that it is exploited in
  the next 30 days and its percentile, recomputed daily. Data from [EPSS](https://www.first.org/epss/) by FIRST. Free to
  use without registration; the EPSS FAQ (checked 2026-12-18) requests attribution when EPSS data is used in
  publications or products, which this credit is.

Where it shows: the *Vulnerable packages* section of a firewall's Security tab (a *KEV* mark on each CVE, an
*Exploitation* column with *Known exploited*, *Ransomware* and the highest EPSS score of each advisory, and a line naming
the packages to update first), the Security Center's vulnerable packages column, the dashboard widget, and the API.
EPSS scores of 10% or more are emphasised. Neither dataset says the firewall is exploitable: they rank the advisories
pkg audit reported.

**Alert.** *Known exploited vulnerability installed* (`security.known_exploited`, critical) is opt-in like the other
security conditions: set a threshold (number of KEV CVEs; 1 = any) on the firewall's Alert Policy tab. It resolves only
from a current audit with the catalog loaded, never because the catalog could not be downloaded.

**How it is fetched.** `cron/security_feed_refresh.php` (every 15 minutes, already scheduled) downloads the KEV JSON
every 12 hours with a conditional request and the EPSS CSV daily, sooner (after six hours) when a newly reported CVE has
no score yet. Both files are downloaded **whole** over HTTPS through the feed engine's transport, so no list of the
fleet's CVEs leaves the server. The whole KEV catalog is stored (about 1,900 rows, table `cve_kev`); of the about
430,000 EPSS scores only those of reported CVEs are kept (`cve_epss`). The state of each source is in
`cve_intel_sources`.

**Safety.** A download that fails, is not the expected file, holds fewer than 500 KEV entries or scores fewer than
100,000 CVEs (a truncated file), or would shrink the stored KEV catalog by more than 20%, is refused and the previous
data stays in use. Failures back off from one hour to a day. Until the catalog has been downloaded once the pages do not
claim that a CVE is not known exploited.

**Off switch.** Set `cve_intel_enabled` to `0` in the `settings` table to stop the downloads (stored data is still
shown).

The CI dependency audit (`scripts/ci/dependency_audit.php`) uses the same parsers: a Composer advisory whose CVE is in
KEV or has an EPSS score is marked `[KEV]` / `[EPSS n%]`. npm reports advisories by GHSA id without a CVE, so its
findings are not marked. When the files cannot be downloaded the audit says the lookup did not run and its result is
unchanged.

## IP reputation blocking (3.89.0)

*Security Center › IP Reputation* turns feeds into enforcement on firewalls.

### What is put on the firewall

A policy-template component of type `ip_reputation` renders two kinds of object:

- **One URL-table alias** (default `OPNMGR_REPUTATION`). The firewall downloads its content from
  `https://<manager>/api/security_rep_list.php?f=<firewall>&k=<template>.<component>&t=<token>` every 1, 6 or 24
  hours. The token is an HMAC that is unique per firewall, template and component. A wrong or unknown token,
  firewall or component gets a plain 404. The token is redacted from every stored plan.
  - OPNsense keeps the URL in `<content>`, with `<updatefreq>` in fractional days.
  - pfSense keeps it in `<url>`, with whole days; pfSense refreshes at most daily.
- **Block rules** at the top of the rule set, `inet46`, optionally logged:
  - inbound, source = alias, on the internet-facing interfaces;
  - outbound, destination = alias, on the internal interfaces.

  Monitor mode installs the alias only and blocks nothing.

Existing rules and aliases are never changed. Unmarked objects are never adopted.

### What the list contains

The list is composed when the firewall fetches it:

1. The current active dataset of each selected feed.
   - A feed is included only if it is enabled, has IP data, and may be re-served to firewalls.
   - Re-serving is allowed when the feed's terms allow it, when it is a custom or customer-specific feed, or when an
     administrator confirmed redistribution for it on the IP Reputation page. That confirmation is recorded and
     audited.
   - A customer-specific feed reaches only that customer's firewalls.
2. Manual block entries (global and the firewall's customer), if the component includes them.
3. Minus allow entries: manual allow entries and enabled allow-list feeds. A partly overlapping network is split
   around the allowed range, so the allowed address is never listed and nothing else is lost.
4. Minus any entry that covers a **protected address**: the manager's source addresses
   (`policy_manager_source_ips`) and the firewall's own management and WAN addresses. Such entries are removed
   whole.

Each successful fetch is recorded: time, entry count, hash and source address. That is the evidence that the data
reached the firewall. It is shown on the IP Reputation page, in the Overview and in IP lookup.

### Safety

- Plans are refused when a selected feed is unknown or may not be re-served, an interface does not exist on the
  firewall, or outbound blocking has no internal interface.
- The management-path guard treats a URL table as possibly containing anything. The only exception is OPNManager's
  own reputation list, which is composed without the manager's or firewall's addresses.
- Deployment is the normal policy pipeline:
  - plan from a fresh backup;
  - approval bound to the plan hash;
  - re-plan before dispatch, per-firewall lock and pre-change backup;
  - a recovery watchdog that reverts unless confirmed, and survives losing contact with the manager;
  - read-back verification.
- Writing is limited to firewalls listed in `policy_apply_lab_firewall_ids` until the platform acceptance tests are
  recorded.

### Walkthrough: enabling malicious IP blocking (3.104.2)

1. *Security > More security tools > IP reputation* (or *Protect* on the Security overview).
2. Tick the feeds. Recommended ones are pre-ticked. Feeds that are off can be ticked by administrators and are
   turned on when you plan; feeds that need an API key say so, and feeds whose terms forbid serving them to firewalls
   cannot be ticked.
3. Choose the firewalls, or a customer for all of its firewalls, and what to block (incoming, outgoing or both;
   *Monitor only* installs the list without blocking).
4. If a ticked feed is not on yet, confirm that the selected feeds' terms allow your use and serving them to your
   firewalls.
5. *Plan protection* opens the plan: review the changes, approve, then apply. A firewall that OPNManager is not yet
   allowed to change shows *Allow changes on this firewall and re-check* to administrators.

Feeds themselves are managed under *Threat feeds*: *Turn on* / *Turn off*, plain-language terms, and per-feed
*Settings* (refresh interval, change threshold, history, API key, and the licence confirmation for feeds whose
published terms do not allow serving them to firewalls).

### Walkthrough: explaining a blocked connection

Enter the address in *IP Lookup*. It shows:

- the feeds that list it, with confidence and first/last seen;
- manual entries;
- for each firewall running IP reputation: "Blocked on <firewall>", or why not (allow entry, protected address, feed
  not selected or not delivered), plus when the firewall last fetched its list.

To unblock, add a manual allow entry. It takes effect at the firewall's next list refresh.

### Limits

- Blocked-connection counts come from agent 1.9.0 block telemetry (3.107.0); per-policy confidence, selected
  destinations and services, and the blocked-traffic alert from 3.112.0 (above). Time-based exceptions are manual allow
  entries with an expiry.
- Rendering is tested against the four sanitised or synthetic configuration fixtures (OPNsense 26.7, pfSense CE
  2.7.2, pfSense Plus 25.07); the endpoint and composition against the test database. Real-device validation is
  recorded per item in [ROADMAP.md](../ROADMAP.md), not here.

### Narrowing a policy (3.112.0)

Under *More options* on the IP reputation page:

- **Minimum confidence**: for feeds that score their entries (AbuseIPDB), entries below the chosen score are left out of
  the list served to the firewall. Entries without a score are always kept.
- **Protect only these destinations / services**: inbound blocking applies only to traffic towards the listed internal
  addresses or networks, and the listed ports (with a protocol). Several of either become an alias next to the list
  alias. Empty means everything, as before. Outbound blocking is not narrowed: it protects clients whatever they reach.
- **Alert**: *Blocked traffic above threshold* (`security.blocked_surge`) is an opt-in alert condition. Set a number of
  packets per day for a firewall, customer or the fleet under Alerts; it compares today's packets blocked by
  OPNManager-managed rules against it.

## Geographic restrictions (3.90.0)

*Security Center › Geographic Restrictions*.

### Country data

The dataset is DB-IP **IP to Country Lite**:

- About 700,000 IPv4 and IPv6 ranges, updated monthly.
- Licensed **CC BY 4.0**: commercial use and redistribution are allowed with attribution. OPNManager shows "IP
  Geolocation by DB-IP" wherever it uses the data.
- MaxMind GeoLite2 is not used, because its EULA restricts disclosure to third parties.

How it is managed:

- An administrator enables downloads after confirming the attribution requirement.
- The download (about 30 MB) runs only in the scheduled job, never in a web request. *Download now* queues it.
- Each download is streamed, validated and stored as a compressed version:
  - A file with more than 1% malformed lines is rejected.
  - So is a file with fewer than `security_geo_min_ranges` ranges (100,000).
  - A change of more than 20% in size, or the disappearance of a country with 50 or more ranges, is **held** for
    approval.
  - The previous dataset stays active in every one of these cases, and earlier versions can be re-activated.
- Ranges without a country (DB-IP `ZZ`) are counted and not stored.

### What is put on the firewall

The `geo_restriction` template component renders a URL-table alias (served by the same per-firewall endpoint as IP
reputation) and **one block rule** at the top of the rule set. When several services are listed, it also adds a
port alias. The rule is **never negated**: it always blocks sources (or, for outbound block lists, destinations)
**in** the served list.

- **Allow mode** ("United States only", "United States and Canada", "Selected countries only"): inbound only. The
  served list is every address *outside* the allowed countries, except:
  - private, link-local, CGNAT, multicast and other special-use ranges, so an upstream router or WAN DHCP keeps
    working;
  - the manager's and the firewall's own addresses;
  - manual allow entries.

  Public addresses the dataset cannot place are blocked. Because the list holds the blocked addresses, an empty or
  not-yet-downloaded table blocks **nothing**: it fails open rather than cutting off every connection. An outbound
  allow list is refused, since it would cut off most of the internet.
- **Block mode** ("Custom"): the listed countries, minus the manager's and firewall's addresses and manual allow
  entries. Unplaced addresses are not blocked. Inbound or outbound.

Each restriction records the service name, ports, interfaces, the business purpose (required), the owner and a
review date. Saving needs a confirmation that the countries match the customer's real access requirements (travel,
suppliers, cloud services, VPN exits). Nothing is assigned or deployed automatically. Temporary exceptions are manual
allow entries with an expiry; they take effect at the firewall's next list refresh (every 6 or 24 hours).

The rule sits above port-forward rules on the same interface, so it applies to forwarded services too. It does not
change NAT, floating rules created by others, or existing interface rules. GeoIP is a supplement to authentication
and access control, never a replacement.

### Walkthrough: configuring country restrictions

1. *Geographic Restrictions*: tick the attribution confirmation and **Enable downloads**. Wait for the scheduled job
   (within 15 minutes); the dataset card then shows the month and the number of ranges.
2. Choose **United States only** (or another preset, or Custom to block countries).
3. Optionally limit it to services, e.g. `3389, 443`, and name the service.
4. Enter the business purpose, the owner and a review date, and tick the confirmation. Click **Save as template
   draft**.
5. Open the template, publish it, **assign it only to the firewalls or customer that need it**, then plan, review
   and approve on *Policy Deploy*. Writing is limited to lab-listed firewalls.
6. Check an address with *IP Lookup*: it shows the country and whether each restriction blocks it.

### Destinations, trusted networks and VPN-only (3.113.0)

- **Protected address or system**: the restriction applies only to traffic towards these addresses (a network alias when
  several). Empty: everything on the interface.
- **Always allow these networks**: sources never blocked by this restriction, for example a partner's office. They are
  left out of the list the firewall downloads.
- **Reachable over VPN only**: every internet source is blocked for the service (no country list), except the networks
  allowed above; users reach it over a VPN. It needs the service's port: blocking every port would cut off the VPN
  endpoint and OPNManager itself.

The exposure page of each firewall lists its **published services** with what restricts each one on the firewall
(country-restricted, VPN only, or open to the internet) and offers *Restrict by country* and *VPN only*, which open this
form prefilled with the service's port and target.

## Manual block and allow entries

Operators (`security.lists`) can add an address or CIDR with a mandatory reason, an optional ticket reference and an
optional expiry, globally or for one customer (scoped users: only their customers). Block entries must be public
addresses; allow entries may be private. Entries are revoked, never deleted, and every change is audited. They reach
firewalls through IP reputation components (block entries if the component includes them; allow entries always).

## IP lookup

*Security Center › IP Lookup* explains an address or network:

- which feeds list it, the matching entries and confidence;
- first and last seen across the versions OPNManager keeps;
- whether the listing is in use, and if not, why: feed disabled, stale and suspended, or listed only in earlier
  versions;
- matching manual block and allow entries, with reason, ticket, author and expiry;
- whether it is a special-use range.

The enforcement panel lists, for each firewall running IP reputation, whether the address is blocked there and why.

## Permissions

| Capability | Default roles | Allows |
|---|---|---|
| `security.view` | all | Security Center pages and IP lookup |
| `security.lists` | admin, technician | manual block and allow entries (within customer scope) |
| `security.feeds` | admin | enable/disable, settings, refresh, test, approve/reject/roll back, custom feeds |
| `security.feed_credentials` | admin | set or remove a feed's API key |
| `template.manage` | admin, technician | save the IP reputation template draft |
| `template.approve` / `template.apply` | admin | approve and run deployments (policy pages) |
| `security.installation` | admin | the Installation tab: view, recheck and export this installation's posture; add and withdraw its exceptions |

## Operations

- Cron: `cron/security_feed_refresh.php` every 15 minutes (in `deploy/opnmanager.cron`); logs to
  `/var/log/opnmgr/security_feed_refresh.log`.
- Settings: `security_feeds_enabled` (1; 0 stops all downloads), `security_feed_timeout_seconds` (60),
  `security_feed_versions_kept` (10).
- Tables (migration 0040): `security_feed_providers`, `security_feed_versions`, `security_feed_events`,
  `security_manual_entries`. Migration 0041: `security_rep_fetches`, and redistribution confirmation on providers.
  Migration 0042: `security_geo_datasets`, `security_geo_cache`, setting `security_geo_min_ranges`.
- Endpoint: `api/security_rep_list.php` (token-authenticated GET; firewalls only).
- Tests: `tests/security_feeds_test.php` (simulated feed server), `tests/security_reputation_test.php` (composition,
  rendering on all four fixtures, endpoint, lookup, builder, pages) and `tests/security_geo_test.php` (range and
  complement arithmetic, dataset pipeline, composition, rendering, endpoint, wizard); all in CI. No feed has been enabled and no
  reputation component deployed on a production installation yet.

## Troubleshooting

| Symptom | Meaning |
|---|---|
| "Update held for review" | The download changed more than the feed's change limit. Compare the counts in the version list, then **Approve** or **Reject**. |
| "refresh rejected: … lines refused: the format may have changed" | The provider returned something else (an error page, a new format). The previous dataset is still in use. The refused-line sample is stored with the version. |
| "rate limited by the provider (HTTP 429)" | Lower the refresh frequency. Keyed APIs show their remaining quota. |
| "this feed needs an API key" | Store the key under the feed's Details (needs `security.feed_credentials`). |
| "Stale: last-known-good in use" | No successful download for longer than *Stale after*. |
| Feed "not deliverable" on IP Reputation | Its terms do not clearly allow re-serving it to firewalls. Confirm permission (if you have it) or use a customer-specific feed. |
| "List fetched: not yet" after a successful apply | The firewall has not downloaded the list. Check that it can reach the manager over HTTPS at the address in `server_url`, and that the alias refresh ran (OPNsense: Firewall › Aliases). |

## Security profiles (3.97.0)

*Security Center > Security profiles* offers ready-made sets of protections:

| Profile | What it does |
|---|---|
| **Monitor only** | Keeps the reputation list on the firewall so matches can be seen; blocks nothing. |
| **Standard** | Reputation blocking inbound (mandatory), and no RDP, SMB, RPC or Telnet from the internet. |
| **Enhanced** (recommended) | Standard, plus reputation blocking outbound, management restricted to listed sources, and no SMB to the internet. |
| **Strict** | Enhanced, plus outbound mail only to authorized servers and DNS only through the firewall. Validate each customer first. |

Custom profiles start empty or from a copy. The comparison table shows exactly what each profile enables.

### Protections

Defined in `inc/security/protections.php`. Each protection documents its risk, what it does, its expected impact,
what it needs and where it works. Modes are *off*, *monitor* (reputation only) and *on*. A protection can be
**mandatory**: only administrators (`security.profile_override`) can turn it off for a firewall.

| Protection | Compiles to |
|---|---|
| IP reputation | The `ip_reputation` component. Feeds are the enabled threat feeds whose terms allow delivery; never Tor or geolocation. |
| Block RDP, SMB and Telnet from the internet | A port alias plus a block rule on `wan_interface`, ahead of other rules. |
| Restrict firewall management from the internet | `management_access` (TCP 22, 80, 443) for `management_sources`. The plan is refused if the manager is not among them. |
| Block SMB to the internet | Pass SMB to private address space, then block SMB, on `lan_interface`. |
| Outbound mail only to authorized servers | Pass TCP 25 to `authorized_smtp_servers` and private space, block the rest. |
| Force DNS through the firewall | Pass DNS to the firewall, block other DNS servers. |

### How a profile reaches firewalls

1. **Publish.** Publishing a draft compiles it into a published revision of the profile's own policy template
   (`managed_by = security_profile`). It needs a deliverable threat feed if reputation is on.
2. **Assign.** Profiles are assigned to customers or firewalls, one profile per firewall: a firewall assignment of
   another profile excepts the customer's on that firewall, with the reason recorded. Publishing a new revision moves
   existing assignments to it, and those firewalls show as *pending* in compliance until deployed.
3. **Customer-specific values.** These are template variables, set per customer or firewall on the profile page:
   `management_sources`, `authorized_smtp_servers`, `wan_interface` and `lan_interface` (the last two default to
   `wan` and `lan`). A missing value is reported by name in the plan.
4. **Overrides.** An override turns one protection off on one firewall. It is a policy exception with a reason, an
   owner and an optional expiry.
5. **Deploy.** The wizard (*Deploy a profile*) assigns the profile to a customer or firewalls and opens the plan. From
   there, approval, the pre-change backup, application, read-back verification and automatic rollback are the policy
   pipeline's. Live apply remains limited to lab firewalls.

Export and import use the `opnmgr-security-profile/1` JSON format. It carries settings only, never feeds, values or
secrets.

Not built yet: scheduled deployments, UPnP and port-forward detection, malicious domain filtering.

### From the firewall page (3.133.0, 3.134.0)

A firewall's **Security** tab shows the profile that applies to it (and where it is assigned), its compliance, the revision
it should have and the one applied, and an open deployment with its planned changes. From there:

- **View plan** assigns a published profile to this firewall (or changes it) and shows the plan; **Push plan** on the plan
  page applies it (3.136.0: a fresh backup is fetched and the plan refreshed automatically when the old one is too old).
- **Remove from this firewall** stops the profile applying there (a firewall assignment is removed; one inherited from the
  customer or site gets a recorded exception for this firewall only) and plans a *removal* that deletes everything the
  profile put on the firewall, reviewed, backed up and rolled back automatically like any change.

The dashboard's firewall inventory lists each firewall's profile next to its name, coloured by compliance.

**OPNManager is not locked out by a profile.** Every plan with a blocking rule puts a management guard rule first, so
the manager can always reach the firewall, and a plan is refused when a block rule could stop the agent reaching the
manager: one aimed at the manager's addresses, or applied outbound to any destination (see
[POLICY_TEMPLATES.md](POLICY_TEMPLATES.md), *Management path*). Since 3.145.0 there is no outbound guard rule: on a
production OPNsense firewall it cut the agent off instead of protecting it (the push reverted itself after 15 minutes).

## Two-person approval (3.104.0)

*Settings > Change approval* decides whether a change to firewalls needs a second person:

| Mode | Effect |
|---|---|
| Off (default) | anyone with approval rights (`template.approve`, administrators) may approve, including the person who planned it |
| High-impact changes | a deployment that restricts management access, adds IP reputation or geographic blocking, a site-to-site tunnel, the emergency block table or block/reject rules, or reaches three or more firewalls, must be approved by someone who did not plan it |
| Every change | no one approves their own change |

"Planned it" includes re-planning any of its targets. Automated re-plans by the system do not count. The deployment page
says when the rule applies and shows *Needs another approver* to the planner instead of *Approve*; the server refuses a
direct attempt as well. Refusals and approvals are audited with both names, and the deployment records that two-person
approval applied. The rule covers every change that goes through approval: policy templates, security profiles and
the VPN wizards. **Emergency blocking is not affected**: it is queued directly so it stays fast.

Before turning it on, make sure a second administrator exists; the settings card warns when fewer than two users can
approve.

## Emergency blocking (3.98.0)

*Security Center > Emergency blocking*, or the **Emergency block** button on the dashboard, the Security overview,
a firewall's page, a customer, IP lookup results and incidents. The button pre-fills the address and scope.

1. **Enter the block:**
   - an IP address or network;
   - where: these firewalls, this customer, these customers, or all my firewalls (always within the user's scope);
   - for how long: 15 minutes, 1 hour, 4 hours, 24 hours, 7 days, custom (5 minutes to 30 days), or permanent
     (administrators: `security.emergency_permanent`);
   - a reason, and optionally a ticket.
2. **Check.** Refused outright:
   - special-use, private and over-broad ranges (`security_net_normalize`);
   - any range covering the manager or a firewall's own addresses.

   Shown before anything is sent: an overlap with the manual allow list, an existing block, and each firewall's
   readiness.
3. **Block now.** Every ready firewall gets the structured agent action `emergency_block` (capability
   `firewall.emergency_block`).

### Status per firewall

| State | Meaning |
|---|---|
| Waiting for the firewall | The command is queued; nothing is confirmed yet. |
| Enforced | The firewall reported that its table contains the entry (`pfctl -T test`). |
| Failed | The firewall reported a failure, or the command ended without confirming. |
| Not ready | Nothing was sent, with the reason. |
| Removed / Expired | The block was undone or its time ran out. |

**Undo** sends `emergency_unblock` wherever the block was sent; each firewall confirms the removal.
`cron/emergency_reconcile.php` (every minute) records confirmations and expiries.

### On the firewall

- **Readiness.** A firewall is ready when it has the table `OPNMGR_EMERGENCY` (an OPNsense "External (advanced)"
  alias) and its inbound and outbound block rules. These are deployed once through a security profile with
  *Emergency blocking ready* (on and mandatory in Standard, Enhanced and Strict). Blocks are table entries, not
  configuration changes, so they take effect within a check-in.
- **What the block command does.** It adds the entry, records it in `/var/db/opnmgr/emergency.list`, starts a detached
  timer (`/usr/local/opnmgr/emergency_expire.sh`) for its expiry, and installs the boot hook
  `/usr/local/etc/rc.syshook.d/start/61-opnmgr-emergency`. After a reboot the hook restores unexpired entries and
  their timers.
- **Expiry works without the manager.** It happens on the firewall, even while OPNManager is unreachable.
- **Several blocks on one address.** Undo or expiry removes the address from the table only when no other active
  block holds it.
- **pfSense (3.146.0).** pfSense has no external alias type, so the table is an empty *host* alias with the same name
  and rules. pfSense empties it on every filter reload and at boot, and there is no syshook directory; instead pfSense
  agent 1.0.7 sets the table to the unexpired entries of `/var/db/opnmgr/emergency.list` at each check-in (every three
  minutes) and drops expired ones. A pfSense firewall is ready only with agent 1.0.7 or later. After a filter reload an
  entry can therefore be missing for up to one check-in.

### Limits

- OPNsense and pfSense (3.146.0). On pfSense a block can be absent for up to one check-in after a filter reload.
- The capability is untested on real firewalls, so it is allowed on lab firewalls only
  (`policy_apply_lab_firewall_ids`).
- The scripts are executed in a sandbox in CI (fake `pfctl` and `daemon`), not yet on a device.
- Internal (private) addresses cannot be blocked; the table blocks traffic from the internet and to it.

## Exposure and risk (3.99.0)

*Security Center > Exposure and risk* shows what each firewall exposes to the internet and which protections are
missing. It works only from OPNManager's own data: the newest configuration backup and its records. It never scans,
and never uses AI to score.

### Score

The score runs from **0 (lowest assessed risk) to 100 (highest)**, the same direction as Clientst0r:

| Band | Score |
|---|---|
| Low | 0–19 |
| Guarded | 20–39 |
| Elevated | 40–59 |
| High | 60–79 |
| Critical | 80–100 |

Each check that finds something adds its weight, or its weight per occurrence up to a cap. The page lists every
contribution with its evidence, the fix, and the estimated improvement.

| Check | Weight (cap) | Source |
|---|---|---|
| Sensitive services published to everyone (RDP, SMB, SSH, FTP, Telnet, RPC, VNC, databases). Since 3.103.2 HTTPS consoles with their own login (Proxmox, Webmin) count as ordinary forwards instead | 15 (45) | configuration |
| Port forwards open to any source | 4 (20) | configuration |
| WAN rule allowing everything (any protocol, source and destination; ICMP-only is not counted) | 25 | configuration |
| GUI or SSH reachable from the internet (matched to the real ports and listening interfaces) | 25 | configuration |
| GUI over plain HTTP | 10 | configuration |
| Root SSH login with a password | 8 | configuration |
| UPnP enabled | 10 | configuration |
| No remote syslog | 3 | configuration |
| No IP reputation / no security profile / protections not applied / emergency blocking not ready | 12 / 5 / 6 / 3 | OPNManager |
| Feeds in use outdated or failing | 6 | OPNManager |
| Updates available / unsupported major release | 8 / 20 | agent telemetry (check-in within 24 hours) |
| Newest backup older than 7 days / unreviewed drift / certificate in use expiring within 14 days | 8 / 5 / 5 | OPNManager |

### Unknown, coverage and confidence

- **Unknown is never safe.** A check that cannot be made (no backup, no recent check-in) adds a share of its weight,
  50% by default (`exposure_unknown_share`), and is listed under *Not assessed*.
- **Coverage** is the share of checks that could be made.
- **Confidence** (high, medium, low) also considers how fresh the backup and the telemetry are.

### Weights, accepted risks, history and reports

- **Weights.** Administrators set weights and the unknown share on *Weights*. A weight of 0 turns a check off.
  Changes are audited.
- **Accepted risks.** Users with `security.exposure_accept` can accept a finding on a firewall, with a reason, an
  owner and an optional expiry. It stays listed but adds nothing while in force, and counts again once it expires or
  is withdrawn.
- **History.** `cron/exposure_assess.php` assesses every firewall every 6 hours and keeps the history; the fleet view
  shows the 7-day trend. *Assess now* re-runs on demand.
- **Customer report.** `security_exposure_report.php?customer=ID` is printable: the scores, then the recommended next
  steps ordered by estimated improvement.

## A simpler Security Center (3.101.3)

The menu has four entries: **Security overview**, **Security profiles**, **Emergency blocking** and
**More security tools**.

- **Overview.** Three numbers sit above one table:
  - the numbers: firewalls at high or critical risk, firewalls protected by a profile, and emergency blocks in force;
  - the table: each firewall's risk (band and score from the latest exposure assessment), its security profile, and
    the issue to fix first, worst first.
  - **Protect** opens the profile deployment with that firewall chosen. **Details** shows every finding.
- **No published profile yet?** The deployment form offers **Publish Enhanced**, the recommended profile, in one
  click.
- **More security tools** gathers the specialist pages: IP reputation, geographic restrictions, threat intelligence,
  exposure details, security scans and IP lookup, plus threat-feed health and what is not measured yet. Each keeps
  its own permission.

### What counts as exposed (3.101.4)

- **Port forwards.** A forward counts only when traffic can actually reach it:
  - the forward has the *Pass* association;
  - or its linked filter rule is enabled;
  - or an enabled WAN pass rule allows its protocol from any source to the target (the address itself, a network
    containing it, or an alias holding it).

  A ping-only rule, or a rule for one source address, opens nothing.
- **Certificates** count only when they are in use.
- **Reverse proxy.** The caveat appears only when a proxy is enabled.

## Exceptions (3.105.0)

*Security > More security tools > Exceptions* lists everything that is deliberately left out of protection, across
features:

| Type | Recorded by | Effect |
|---|---|---|
| Protection turned off | a security profile override on one firewall | the protection is left out of that firewall's next plan |
| Accepted risk | an exposure finding accepted on one firewall | the finding stays listed but does not count toward the score |
| Allowed address | the manual allow list (global or one customer) | the address is subtracted from every IP reputation list; an emergency block still applies, with a warning when it is placed |

Each row shows the reason, owner, who added it and when, and the expiry. The cards count exceptions in force, those
expiring within 14 days, those with no expiry date, and those that ended (expired or withdrawn). *Withdraw* goes
through the feature that recorded the exception, with its permission (security profiles, exposure, or manual lists)
and the user's customer scope, and is audited there. New exceptions are added where the decision is made: the
security profile, the exposure finding or the threat feeds page.

## Security reports (3.105.0)

Security reports are part of [Customer Reports](CUSTOMER_REPORTS.md), so they have the same scopes (firewall, site,
customer, fleet), periods, schedules, email delivery, PDF, CSV and share links. *Security reports* on the tools page
opens Customer Reports with the security sections ticked; schedules have a *Contents* choice (service report,
security report, everything).

| Section | What it shows |
|---|---|
| Executive summary | in a security report: average exposure score, firewalls High or Critical, IP reputation coverage, security changes, emergency blocks, exceptions in force, feeds not current |
| Exposure scores | each firewall's newest assessment at the end of the period, the change since the period started, confidence, and the largest findings |
| Protection coverage | IP reputation (blocking or monitor only, when the firewall last downloaded its list and how many entries), geographic restriction, security profiles applied |
| Changes and approvals | policy deployments that touched the firewalls (planner, approver, whether a second person approved, status) and emergency blocks |
| Exceptions | exceptions in force at the end of the period, and how many were added and ended during it |
| Threat feed health | enabled feeds, their state and last successful download (as of generation) |
| Recommendations | in a security report, security actions only: reduce High or Critical scores, turn on IP reputation, give exceptions an expiry date, fix failing feeds |

Every figure comes from a stored record. Blocked-connection counts are reported as *not measured*: the agent does not
report firewall log or pf table statistics yet. A report with no section selection is the service report it was
before 3.105.0, so existing schedules are unchanged.

## DNS filtering (3.106.0)

*Security > More security tools > DNS filtering* stops devices reaching malware, phishing, command-and-control and
scam sites: the firewall's DNS resolver (Unbound) refuses to look up domains on the chosen lists.

| Source | How it reaches the firewall |
|---|---|
| OPNsense's own lists (Hagezi Threat Intelligence Feeds Mini/Medium/full, NetAPI compromised domains, badware hosters, scams, dynamic DNS, DoH/VPN bypass, gambling, ads) | each firewall downloads them from the publisher; OPNManager does not redistribute them (Hagezi: GPL-3.0) |
| Your domain feeds (custom or customer feeds with domain data) | served by OPNManager from a tokenised URL, like the IP reputation list; built-in feeds whose terms do not allow re-serving are refused |
| Domains to block or allow (at most 64 each) | written into the policy |

On the firewall this is one blocklist policy under *Services > Unbound DNS > Blocklist* (OPNsense 25.7 or later),
marked as managed, plus a daily cron job *Refresh DNS blocklists*. Other blocklist policies are not touched. The
OPNManager server's own name is always on the allow list, and a plan that would block its domain is refused.

Because OPNsense loads blocklists only when its "Update Unbound DNSBLs" action runs, applying a plan that changes
DNS filtering runs `configctl template reload OPNsense/Unbound/*` and `configctl unbound dnsbl` after the install,
and the recovery timer runs them again after a rollback. These are the only follow-up commands, from a fixed list.

Limits:
- Unbound must be enabled; the plan is blocked otherwise.
- Only clients that use the firewall for DNS are filtered. Pair it with *Force DNS through the firewall*.
- Large lists need memory; prefer the Mini or Medium threat list on small firewalls.
- pfSense (pfBlockerNG) is not managed.
- abuse.ch URLhaus and ThreatFox are not built-in feeds: since 21 October 2026 their exports need an Auth-Key and
  their terms do not cover re-serving to customers' firewalls. Add one as a customer feed with that customer's key
  if their terms allow it.

## Network protections added in 3.106.0

| Protection | What it does | Built-in profiles |
|---|---|---|
| DNS filtering of malicious domains | the DNS filtering policy above with the Hagezi threat list (size Mini, Medium or full) | Enhanced, Strict |
| Turn off UPnP | removes os-upnp's *enable* setting and reconfigures the plugin so the service stops (OPNsense only); removing the protection does not switch UPnP back on | Enhanced, Strict |
| Send logs to a remote server | a remote syslog destination (UDP 514) to the server in the `syslog_host` variable | none (needs a server per customer) |

Broad port forwards and any-to-any internet rules stay detection-only (exposure scoring): narrowing a NAT rule
automatically would break the service it publishes.

## Blocked-traffic telemetry (3.107.0, agent 1.9.0)

Agent 1.9.0 reports what the block rules OPNManager manages have blocked. Only rules whose description carries the
`[opnmgr:tpl=N:obj=KEY]` marker are reported: IP reputation, geographic restriction, emergency blocking and the
block rules of security profiles. Rules made by hand on the firewall, and passed traffic, are never reported.

| Figure | Source on the firewall | Notes |
|---|---|---|
| Blocked packets and bytes per rule | pf rule counters (`pfctl -vvsr`), matched by the rule label found next to the marker in `/tmp/rules.debug` | cumulative since the rules were loaded; the manager stores increases, sets a baseline on the first report and detects resets |
| Blocked addresses | new lines of `/var/log/filter/latest.log` for those labels (at most 4 MiB per check-in, top 100) | inbound rules: the source; outbound rules: the listed destination (never the internal client) |
| Blocked ports | the same log lines, inbound rules (top 25) | shown with a service name where common |
| Countries | the manager, from the DB-IP dataset | resolved by the feed job; needs Geographic restrictions' dataset |

Addresses and ports need logging on the rule (the default for every managed block rule). Where it shows: the
Security overview (*Blocked in the last 7 days*), the dashboard (*Blocked today*, *Top blocked countries*, *Top
blocked services*) and security reports. A firewall whose agent does not report is *not measured*, never zero.

Rollout: 1.9.0 is published held. Promote it to a pilot firewall first:

    php scripts/agent_rollout.php --pilot <firewall id> --stage pilot --apply
    php scripts/agent_rollout.php --stage fleet --apply

## Installation (this OPNManager installation's own posture)

*Security Center > Installation* (`security_installation.php`, `inc/security/installation_posture*.php`) reports the
local configuration health of **this installation**: the manager host, its settings, accounts, keys and records. It does
not assess managed firewalls (fleet exposure stays on the Overview tab) and **it is not a compliance certification**.

### Who can see it

Traced from `inc/permissions.php` and the pages: host diagnostics were already administrator-only (`system_update.php`
with the PHP security section, `diagnostics.php`, `logs.php`, `nginx_logs.php`, `system_backup.php` and `settings.php`
call `requireAdmin()`); `health.view` and `report.view` (all roles) cover firewalls and customers, never the manager
host. The Installation tab is installation-wide and cannot be narrowed by customer scope, so it has its own capability
`security.installation`, administrators only. No existing capability fitted exactly: `security.manage` and
`settings.manage` mean changing settings, while this page is mainly reading and exporting host posture.

| Who | Page, export, recheck, exceptions |
|---|---|
| Administrator | allowed |
| Technician (scoped or unscoped) | 403, tab hidden |
| Read-only | 403, tab hidden |
| Any other role (the retired customer role) | refused before the page runs, or 403 |

Every POST (recheck, add or withdraw an exception) also needs the CSRF token. The audit log records
`security.installation_view` (at most once per user per 15 minutes), `security.installation_export`,
`security.installation_recheck`, `security.installation_exception_add` and `security.installation_exception_revoke`;
refusals are `authz.denied`.

### What each check reads

All checks are read-only and make **no network connection** and run no command. A check that could not be measured is
**unknown**; one that does not apply (the feature is off, nothing enrolled) is **not applicable**. Severity says how
serious the finding is when it does not pass.

| Check | Reads | Pass / warn / fail |
|---|---|---|
| `identity.mfa_coverage` | `users` (TOTP enrolled, per role), `require_mfa_for_admins` (no row = required) | fail if not required; warn if an admin or other staff has no second factor |
| `identity.privileged_accounts` | active admins, `last_login` | fail with no admin; warn if one has not signed in for 90 days (names masked) |
| `identity.excessive_permissions` | roles, `user_customer_scopes` | warn if more than 3 admins and they are most of the staff; unscoped technicians are reported |
| `identity.api_tokens` | `api_tokens`, `public_api_enabled` | not applicable when the API is off and no token is active; warn for tokens without expiry or unused 90 days |
| `identity.retired_customer_accounts` | `users` with role `customer` | fail if any is still active (OPNManager is staff-only) |
| `identity.sso` | `sso_*_enabled`, LDAP URI/StartTLS, SAML signing, OIDC local sign-in | not applicable when off; warn for unencrypted LDAP |
| `exposure.raw_shell` | `raw_command_mode()` | fail for "any command" |
| `exposure.public_api` | `public_api_enabled` | warn when on (accept with an exception if an integration uses it) |
| `exposure.two_person` | `policy_two_person` | warn when off |
| `exposure.agent_auth` | `agent_auth_policy()`, firewalls without signed requests, legacy exemptions | fail compatibility, warn prefer_signed or an active exemption |
| `exposure.integrations` | `connect_enabled`, kill switch, enabled `integration_destinations`, AI report summaries | informational list |
| `exposure.login_page` | nothing | always unknown: internet reachability can only be tested from outside |
| `php.runtime_patch` | the stored verdict of `scripts/php_security_check.php` (`php_security_result`) | green/yellow/red; unknown if none or older than 7 days. It is never re-run here |
| `php.display_errors`, `php.expose_php`, `php.session_cookies` | `ini_get()`, `session_get_cookie_params()` in the web request | unknown when computed from the command line |
| `tls.manager_certificate` | a local PEM file: `OPNMGR_TLS_CERT_FILE`, else `/etc/letsencrypt/live/<manager host>/cert.pem` | unknown if not readable (usually root-only); fail under 14 days or a host mismatch, warn under 30 |
| `files.env`, `files.code_writable`, `files.keys_dir` | `stat()` modes and owners, computed for the web server user (`www-data`), so the answer does not depend on who runs the check | `.env` world-readable = fail; code writable by the web server = fail; key directory open to others = fail |
| `keys.master_key` | `opnmgr_crypto_status()` (presence only) | fail when secrets cannot be encrypted |
| `keys.agent_release_keys` | `config/agent_release_keys.pub` (key-id prefix only) | fail with no pinned key |
| `keys.release_manifest` | signing key configured, `downloads/manifest.json` verifies | warn without a key or manifest, fail if it does not verify |
| `keys.firewall_ssh_keys` | count of enrolled firewalls with a stored key | warn for missing keys |
| `backup.firewall_configs` | newest `backups` row per firewall | warn older than 48 hours, fail never |
| `backup.manager_self` | archives in the System Backup directory | unknown if unreadable; warn none or older than 30 days. A VM snapshot cannot be seen |
| `backup.restore_evidence` | audit `system_backup.restore`, `backup.restore.verified` | unknown when no restore is recorded |
| `agents.versions_current` | agent versions against `AGENT_VERSION` / `PFSENSE_AGENT_VERSION` | warn when behind |
| `agents.manifest_verification` | OPNsense agents older than 1.9.5 (the first that verifies the signed manifest) | warn |
| `agents.pilot_coverage` | `agent_rollout_*` settings, pilot firewalls (read directly: `agent_rollout_state()` may auto-promote) | warn for auto-promote or no pilot |
| `ops.emergency_access` | active admins (local sign-in always allowed for admins), active and permanent emergency blocks | warn with fewer than two admins |
| `credentials.age` | agent credential rotation/issue date, `firewall_ssh_keys`, `api_tokens` | warn older than 365 days |
| `audit.health` | `audit_log` volume, last entry, longest quiet period in 7 days | warn when nothing in 7 days; notes that the log is never pruned |
| `install.version` | `VERSION` against the loaded application version | warn when they differ |
| `install.dependencies` | `composer.lock` package count | always unknown: `composer audit` contacts the advisory database and is not run here (CI audits releases) |
| `feeds.staleness` | enabled threat feeds' health | warn for stale, failing or never-downloaded feeds |

### Caching

The result is computed on demand and cached for 5 minutes in the settings row `installation_posture_cache` (one row,
overwritten). *Recheck now* recomputes it. `php scripts/installation_posture_refresh.php` does the same from the
command line (optional, not scheduled; PHP web settings then show unknown until a web recheck). Nothing is changed on
the host or any firewall.

### Exceptions

An administrator can accept a warning or failure with an exception: the check and its scope (`installation`), a reason
(10 to 500 characters), an owner (an active staff account) and an expiry date (required, at most 365 days). The
finding is then shown as *Accepted* and counted separately. An expired exception stops suppressing at once (the page
says it lapsed); *Withdraw* sets `revoked_at` / `revoked_by` and keeps the row. Rows are never deleted. They live in
`installation_posture_exceptions` (migration 0091), separate from the firewall exceptions on *Exceptions*, because
only administrators may see them.

### Export

`security_installation.php?export=json` downloads the report (`schema: opnmgr.installation-posture/1`): `generated_at`
and `computed_at` (UTC), `installation_version`, `scope`, the statement *This report is not a compliance
certification.*, `summary`, every check (as above, with `accepted_by_exception`), the exceptions (owner and creator
masked as `a***e`) and `limitations`. It contains no secret value, no `.env` content, no key material, no password hash
or TOTP secret, no firewall address or hostname, and no full username. The page prints cleanly (*Print*; forms are
hidden). Posture data is never sent anywhere by OPNManager; the export is only what the administrator downloads.

### Limitations

- It describes this installation only; managed firewalls are on the Overview and Exposure pages.
- Sign-in page reachability from the internet and the dependency audit are unknown by design (no outbound calls).
- Root-only files (usually the TLS certificate) and directories the web server cannot list are unknown.
- PHP web settings are measured only in a web request.
- On a default host expect unknown for: sign-in page reachability, dependency audit, the TLS certificate (root-only),
  restore evidence (until a restore is recorded), and the PHP verdict until `scripts/php_security_check.php` has run.
