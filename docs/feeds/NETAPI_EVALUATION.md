# NetAPI compromised-IP feed: evaluation (issue #102)

Issue [#102](https://github.com/agit8or1/OPNMGR/issues/102) proposes the NetAPI compromised-IP list as a built-in
threat feed, because the built-in abuse.ch Feodo Tracker feed is empty. This is the evaluation, done on 2026-12-15
without enabling anything. **Decision: added to the built-in catalog, disabled, with the attribution NetAPI's licence
requires and stricter staleness defaults than other feeds. Not enabled on any installation, and it does not replace
Feodo Tracker in the catalog** (both stay; an administrator chooses).

Evidence comes from one read-only download of the list (plain HTTPS GET, no credentials, no account), two conditional
requests, the provider's public pages, RDAP, the TLS certificate and the Wayback Machine index. The issue author states
that they work on NetAPI; the claims in the issue were checked rather than taken over (see the table at the end).

## Summary

| Question | Finding | Verdict |
|---|---|---|
| Publisher | NetAPI, operated by CodeRockers LTD, a company registered in Cyprus (Efesou 9, 5280 Paralimni), named in the terms of service and on the contact page | identifiable |
| Transport | HTTPS only, valid certificate for `netapi.com` (Google Trust Services WE1, 2026-11-25 to 2027-02-23), served through Cloudflare | OK |
| Domain history | `netapi.com` registered 2004-02-04 (Namecheap, Cloudflare DNS). The Wayback index shows unrelated content until 2005, then mostly 403/redirect responses, and HTTP 200 pages again from 2025: the current service is young | young service, no long track record |
| Licence | CC BY 4.0, stated on the list page and in the terms of service, section 4.3 ("Open data (CC BY 4.0)"): everything provided without a paid plan | allows commercial use and re-serving to customers' firewalls |
| Attribution | "Credit NetAPI with an active link to [https://netapi.com/compromised-ips/] wherever the data is shown or shared", in your own words, for example on a product page, in the docs, a README or the header of a list | done (see below) |
| Format | One IPv4 address per line, no comments, no header, LF, final newline, `text/plain; charset=utf-8` | parsed by the existing `plain` parser |
| Size | 35,958 addresses, 513,066 bytes; about 142 KB per stored version (compressed) | well inside limits |
| Freshness | `Last-Modified` 21:30:41 UTC at a 22:00 UTC download, a new file at 22:30:41 UTC (2.6% changed); entries leave the list 48 hours after the last attack | hourly, confirmed (see the re-check below) |
| Conditional GET | 304 for `If-None-Match` (the weak `W/"…-gz"` ETag of a compressed response, or the strong form a 304 returns) and for `If-Modified-Since`; 200 for a mismatching ETag | works with the feed engine's requests |
| Parser result | `security_feed_parse('plain', …)` on the real file: 35,958 lines, 35,958 accepted, 0 refused, 1.6 s | OK |
| Duplicates | 0 duplicate lines; every entry a single address (/32) | OK |
| Special-use / bogons | 0 private, reserved, documentation, CGNAT, multicast or other special-use addresses (the engine's screening refused none); 0 addresses in Team Cymru's full IPv4 bogon list of the same day | OK |
| CDN and infrastructure | 0 in Cloudflare, AWS CloudFront or Fastly edge ranges; 0 in GitHub's service ranges (hooks, web, API, git, pages); 0 of 12 major public DNS resolver addresses; 0 DNS root servers | OK |
| Cloud tenants | 161 in AWS ranges, 507 in Google Cloud, 535 in DigitalOcean, 70 in Oracle Cloud, 82 in Linode/Akamai Cloud, 284 in the Azure ranges GitHub publishes for Actions runners: individual /32 tenant addresses, not CDN or provider infrastructure | expected for attack sources; reassignment risk (below) |
| Confidence | NetAPI's page: 61% of listed addresses were seen by two or more sensors, so about 39% rest on a single sensor | weaker than a multi-source list |
| False-positive handling | Removal by the address owner after e-mail confirmation (https://netapi.com/compromised-ips/removal/); known research scanners (Shodan, Censys) are excluded by reverse DNS; port scans alone are not listed | provider process exists; nothing to verify independently |
| `robots.txt` | `Disallow: /api2/` | addresses crawlers; the list page publishes this URL "for firewalls and scripts", so a firewall-style fetch is the documented use |

## Licence and attribution

The terms of service (effective 2026-11-25) put everything NetAPI publishes without a paid plan under CC BY 4.0
(section 4.3), which overrides the paid-data restrictions of section 4.2. The list page repeats it: commercial use,
redistribution and merging into other block lists are allowed, with credit to NetAPI and an active link to
`https://netapi.com/compromised-ips/`. The terms disclaim any warranty of accuracy.

How OPNManager meets the attribution requirement:

- the catalog entry's licence links to `https://netapi.com/compromised-ips/` on the Threat Feeds page (the licence
  column and the feed's details), and its conditions state the requirement;
- [docs/SECURITY_CENTER.md](../SECURITY_CENTER.md) credits NetAPI with that link in the built-in feed table;
- the feed's history and the IP lookup page name the feed and link to its entry on the Threat Feeds page.

Not done, and an operator's call: the firewall alias that IP reputation enforcement writes is named and described
generically ("Security Center IP reputation") and merges all enabled feeds. An MSP that shows the alias contents to
its customers, or hands them the list, should credit NetAPI there as well.

## Behaviour in OPNManager's feed engine

Checked against `inc/security/feeds.php` and, where marked, fixed in the engine for every feed.

| Property | How the engine handles it |
|---|---|
| Maximum entries | `max_entries` 200,000 (column default); a larger download is rejected and the active dataset stays |
| Maximum size | `max_bytes` 16 MiB; a larger body is an error, never a truncated list |
| Duplicates | entries are keyed by canonical network, so a repeated line is stored once |
| Empty or broken download | rejected (no usable entries, or more than 20% of lines refused); last-known-good stays active |
| Large change | more than 50% added + removed is **held** for review; the active dataset stays |
| Held downloads (fixed) | Before this change a held download stored the new ETag and counted as a success. The next refresh was then answered 304 and reported "unchanged" while the provider had moved on, and a feed whose updates were all held never became stale. Now a held download keeps the active data's validators and success time, and identical held content is stored once. Tests: `tests/security_feeds_test.php` |
| Conditional GET | `If-None-Match` and `If-Modified-Since` on scheduled refreshes once a dataset exists; a 304 keeps the active version |
| Failure recovery | failures back off exponentially up to the refresh interval; last-known-good stays in use |
| Staleness | stale after `stale_after_hours`; `keep` (default) keeps using the data, `suspend` stops |
| Per-feed defaults (new) | A catalog entry may now set `max_entries`, `max_change_pct`, `stale_after_hours` and `stale_action`. They apply when the feed is first inserted, never over an administrator's later choice. Tests: `tests/security_feeds_test.php` |
| Rollback | every accepted or held download is a version (10 kept, the active one never pruned); approve, reject and roll back are audited |
| Protected addresses | enforcement drops any entry covering the manager's or the firewall's own addresses, and manual allow entries punch holes (`inc/security/reputation.php`) |

### Settings chosen for this feed

- **Refresh every 60 minutes, minimum 60.** The provider regenerates the file hourly and answers unchanged requests
  with 304, so an hourly conditional request costs one small response when nothing changed. Hourly refreshes also keep
  each change small; a daily refresh of a 48-hour list would replace about half of it each time and be held for
  review every day.
- **Stale after 24 hours, then `suspend`.** Every entry expires from the source 48 hours after its last attack, and
  many are cloud or residential addresses that change hands. A copy that has not been refreshed for a day is
  increasingly wrong, and blocking a reassigned address is the main false-positive risk of this list. When
  refreshes fail for 24 hours the data stops being used until a refresh succeeds.
- **Change limit 50%, maximum 200,000 entries** (the defaults), so a sudden doubling or collapse is held, not applied.
- Category `abuse`, risk `medium`: attack sources seen by one provider's sensors, not command-and-control servers.

## Risks and limitations

- **One observer.** All data comes from NetAPI's own sensors, and about 39% of addresses rest on a single sensor.
  There is no independent corroboration.
- **Young service.** The current NetAPI service appears from 2025; there is no long public record of its accuracy
  or availability. The publisher is identifiable, but that is not a quality record.
- **Shared and reassigned addresses.** Cloud tenants (at least 1,639 addresses in the six provider ranges above) and
  residential addresses behind CGNAT or dynamic assignment can be reused by someone else within the listing window.
  72 /24 networks hold 50 or more listed addresses each (6,069 addresses in total), a sign of whole infected or
  rented ranges; blocking them is intended, but a legitimate customer in such a range will be affected.
- **The issue's 93% uniqueness figure was not verified.** It needs the other feeds downloaded and compared, which
  this evaluation did not do. It does not affect the decision.
- **Not validated on a real installation.** The evaluation used one download and the engine's own parser and
  screening; the feed has not been enabled on the maintainer's installation, and enforcement of any feed on a real
  firewall is still limited to lab devices (roadmap `seccenter.feeds`, `seccenter.ip_reputation`).

## Checks of the issue's claims

| Claim (issue #102) | Observed 2026-12-15 |
|---|---|
| About 33,500 IPv4 addresses from the last 48 hours | 35,958 at 22:00 UTC; the page showed 35,787 |
| One address per line, no comments; the `plain` parser reads it | yes: 35,958 accepted, 0 refused |
| Below the default `max_entries` of 200,000 | yes |
| 93% not in the other built-in IP feeds | not checked |
| CC BY 4.0, commercial use and re-serving allowed, with credit | yes (list page and terms section 4.3); the credit must link to `https://netapi.com/compromised-ips/` |
| Regenerated hourly; unchanged file keeps Last-Modified and ETag, conditional request gets 304 | 304 confirmed for both validators; a new file one hour later (22:30:41 UTC) |
| Cloudflare proxy ranges excluded | 0 addresses in Cloudflare's published IPv4 ranges |
| Owners can request removal | removal page exists (e-mail confirmation); not exercised |

## Hourly re-check

At 22:36 UTC a conditional request carrying the 21:30 validators returned **200** with a new file: `Last-Modified`
22:30:41 UTC, ETag `"20d8c-6b21bf91-gz"`, 36,207 addresses (all accepted, none duplicated). Against the 21:30 file:
589 added and 340 removed, 2.6% of the list. Requests made earlier in that hour with the same validators returned 304.
So the file is regenerated hourly at about half past, and an hour's change is far below the 50% hold limit.

Both files were then run through `security_feed_refresh()` on a test database (opnsense_fw_test_sc), with the real
bodies and headers served through the engine's transport seam: the first refresh activated version 1 (35,958 entries,
0 refused, 141,799 bytes stored compressed), a 304 kept it ("not modified", with `If-None-Match` and
`If-Modified-Since` sent), and the next hourly file activated version 2 (+589 / -340). The test rows were removed
afterwards. This is a simulation with real data, not a validation on an installation.

## Reproducing

All downloads go to an empty scratch directory; nothing is stored in the repository and no credential is sent.

```sh
curl -sS -D headers.txt -o feed.txt https://netapi.com/api2/netapi-compromised-ips.txt
curl -sS --compressed -o /dev/null -w '%{http_code}\n' -H 'If-Modified-Since: <Last-Modified from headers.txt>' \
     https://netapi.com/api2/netapi-compromised-ips.txt                                  # 304 when unchanged
php -r 'require "inc/security/net.php"; require "inc/security/feeds.php";
        $p = security_feed_parse("plain", file_get_contents("feed.txt"), ["ipv4"]);
        printf("%d lines, %d accepted, %d refused\n", $p["lines"], count($p["entries"]), $p["rejected"]);'
```

Cloud and CDN ranges came from each provider's published list on the same day: Cloudflare `ips-v4`, AWS
`ip-ranges.json`, Google `goog.json` and `cloud.json`, Fastly `public-ip-list`, DigitalOcean `geo/google.csv`,
Oracle `public_ip_ranges.json`, Linode `geoip.linode.com`, GitHub `api.github.com/meta`, and Team Cymru
`fullbogons-ipv4.txt`.

## Draft comment for issue #102 (not posted)

> Thanks for the detailed proposal, and for saying you work on NetAPI.
>
> We evaluated the list on 2026-12-15 from one plain download. The `plain` parser accepted all 35,958 lines; there
> were no duplicates, no special-use or bogon addresses, and nothing in Cloudflare, CloudFront or Fastly edge ranges
> or the major public resolvers. Conditional requests return 304 for both the ETag and `If-Modified-Since`, and
> the CC BY 4.0 terms (list page and ToS section 4.3) cover re-serving the data to customers' firewalls.
>
> It is now in the built-in catalog as **NetAPI compromised IPs (48 hours)**, **disabled by default** like every
> other feed. The licence link goes to https://netapi.com/compromised-ips/ on the Threat Feeds page, and
> docs/SECURITY_CENTER.md credits NetAPI. Because the list only covers 48 hours, and many entries are cloud or
> residential addresses that get reassigned, its defaults are stricter than the other feeds': hourly refresh, and the
> data stops being used if no refresh has succeeded for 24 hours. Feodo Tracker stays in the catalog; administrators
> choose which feeds to enable.
>
> Not verified on our side: the 93% uniqueness figure, and the list's accuracy over time. About 39% of entries rest
> on a single sensor, by your own page. The evaluation, with the evidence, is in docs/feeds/NETAPI_EVALUATION.md.
>
> Reviewing the feed engine for this turned up one problem that affected every feed: a refresh held for review stored
> the new ETag, so later refreshes got 304 and the held state hid real staleness. That is fixed in the same change.
