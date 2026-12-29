# Onboarding and offboarding

Guided onboarding brings an MSP customer's OPNsense and pfSense firewalls under management in steps that can be
checked and undone. Offboarding hands a customer over when they leave. Both are staff-only (OPNManager has no
customer logins) and both work only with data OPNManager already holds: there are no vendor APIs, and neither
workflow ever sends a command to a firewall.

Pages: **Fleet > Onboarding** (`onboarding.php`) and **Fleet > Offboarding** (`offboarding.php`).
Code: `inc/onboarding.php` (import, validation), `inc/onboarding_apply.php` (apply, cancel, rollback),
`inc/onboarding_report.php` (baseline, first-day report, permission preview, blueprints), `inc/offboarding.php`.
Schema: migration `0095_onboarding_offboarding.sql`. Tests: `tests/onboarding_test.php`, `tests/offboarding_test.php`.

## Who can do what

| Capability | Roles | Covers |
|---|---|---|
| `onboarding.manage` | administrator, technician | every onboarding page and action |
| `customer.offboard` | administrator | dependency preview, legal hold, export, offboarding run, receipts |

Read-only users have no access to either page. Customer scope applies throughout: a technician limited to some
customers can only name those customers in an import, only sees firewalls that already belong to them, and gets
"Batch not found" (404) for a batch that touches any other customer, exactly as for a batch that does not exist.
Only staff without a customer scope can create customers or take firewalls that belong to no customer yet. Every
POST needs a valid CSRF token.

## The onboarding wizard

1. **Import** a CSV (upload or paste), or pick firewalls that belong to no customer and give them one customer,
   site, time zone and optional device group. Optionally choose a blueprint.
2. **Validate (dry run).** Every input line becomes a row with a status and messages. Nothing outside the
   onboarding tables changes. The read-only baseline (latest backup, last check-in, agent version, platform) is
   copied from stored data.
3. **Review** the batch page: rows, permission preview, blueprint preview and first-day report. The first-day
   report can be downloaded as JSON.
4. **Apply**, or **Cancel** the draft. An applied batch can be **rolled back**.

Importing the same normalised content again (same user) returns the existing draft or applied batch unchanged.
Applying content that is already in place marks every row `unchanged` and creates nothing.

### CSV format

UTF-8, a header row, comma separated, double quotes for fields containing commas. Limits: 256 KB, 500 rows, 255
characters per field, no control characters.

| Column | Required | Meaning |
|---|---|---|
| `customer` | yes | Existing customer (exact name, case-insensitive) or a new one (unrestricted staff only) |
| `site` | yes | Existing site of that customer, or a new one |
| `firewall_id`, `hardware_id`, `hostname` | no | Identify an enrolled firewall; when several are given they must name the same one |
| `timezone` | no | IANA name (`America/New_York`); applied to sites the batch creates |
| `group` | no | Existing firewall group (Fleet > Groups) of that customer, or a fleet-wide one |
| `wan_provider`, `wan_circuit_id`, `wan_down_mbps`, `wan_up_mbps` | no | Circuit notes, stored on the batch row only |
| `lan_subnet` | no | Declared IPv4 LAN, e.g. `10.20.1.0/24`, used by the address-space check |
| `blueprint` | no | Blueprint name, for the preview |
| `notes` | no | Free text kept with the row |

Any other column is refused. A file with **any column that looks like a credential** (names containing
`pass`, `secret`, `token`, `key`, `psk`, `credential`, `auth`, `private` or `cert`) is refused as a whole and
nothing is stored: onboarding never accepts passwords, keys or tokens. Firewalls are enrolled with the agent
(Add firewall), never with credentials from a spreadsheet.

### Validation, deduplication and conflicts

- **invalid**: a field fails its format; the customer is not in the user's scope (same message whether or not it
  exists); a customer has a near-identical name to an existing one ("Acme Dental, Inc." vs "acme dental"), which
  is flagged rather than merged or duplicated (genuinely different names such as "Acme Dental" and "Acme Dental
  Group" are different customers); the customer was offboarded; the firewall belongs to another customer, or to
  another site of this customer (onboarding never moves a device); the firewall's agent access is disabled; the
  group or blueprint is not found; a hostname matches several firewalls.
- **duplicate**: the same customer, site and firewall identity (or the same customer and site without a device)
  repeated; skipped.
- **conflict**: one firewall claimed for different customers or sites in the same file; several spellings of one
  new customer in the same file.
- A row naming a device that is not enrolled yet is valid with a warning: the site is prepared and the firewall
  can be enrolled later.

Apply re-validates against the current state and is refused while any row is invalid or in conflict.

### What apply does, and what rollback undoes

Apply, in one transaction, creates the customers and sites the batch names, assigns each matched firewall (only one
that has no customer, or has this customer but no site), and adds device-group memberships. Each row records what
it created or changed. Audit entries: `onboarding.import`, `onboarding.apply`, `customer.create`, `site.create`,
`firewall.assign`.

Rollback needs a reason and undoes, in reverse order and only while still as the batch left them: group memberships
it added, assignments it made (restoring the previous customer and site), then sites and customers it created, but
only when nothing else refers to them (firewalls, reports, schedules, integrations, groups, Connect links, probes,
staff scopes, a legal hold). Everything kept is listed with the reason in the rollback record on the batch page
(`onboarding_batches.rollback_json`). Customers, sites, assignments and audit entries that existed before the
batch are never touched, and the batch and its rows remain as the record.

### Blueprints

A blueprint is a reusable description of a customer's standard site, stored per customer (or for all customers,
unrestricted staff only):

- **LAN template** with `{site_index}`, e.g. `10.20.{site_index}.0/24`; the n-th site of that customer in a batch
  gets index n (1-254).
- **Service exceptions**, one per line: `name,tcp|udp,port or range,source`, where the source is an IPv4 network,
  `any`, or `{site_lan}`.

Blueprints are only rendered as previews on a batch (and the preview notes when a declared `lan_subnet` differs
from the template). They are never stored on a firewall, turned into rules or pushed.

### First-day report

From stored data, for the firewalls of the batch:

- **Firmware**: updates available, or the last update check older than seven days or never made.
- **Backup quality**: no backup, a latest backup that did not parse, or one older than seven days.
- **Management exposure**: management findings of the latest exposure assessment (management reachable from the
  internet, plain-HTTP GUI, SSH root password login); "not assessed" when there is none.
- **HA health**: CARP members whose partner is not identified, both members MASTER, or a sync status that is not OK.
- **Conflicting address space**: overlapping LAN networks between different sites of the **same** customer, from
  the batch's declared subnets, its firewalls' reported LANs and the customer's other firewalls. Identical private
  networks at different customers are normal and never reported.
- **Missing evidence**: no backup, no check-in in 24 hours, no exposure assessment, unverified platform detection,
  unknown agent version.

## Offboarding

For a customer leaving the MSP. Administrators only.

1. **Dependency preview**: firewalls (and whether their agents hold credentials), sites, backups and reports
   (kept), enabled report schedules, active share links, integration destinations bound to the customer, active
   Connect mappings and directory links, probes, API tokens of staff whose scope is only this customer, queued
   commands, pending window-update jobs, audit entries.
2. **Legal hold and retention**: a hold (with a reason) blocks deleting the customer (Customers page), its firewalls
   (`api/delete_firewall.php`) and their backups (`api/delete_backup.php`), and stops an onboarding rollback from
   deleting it. Without a hold the default retention still keeps all history: offboarding never deletes anything and
   there is no bulk purge.
3. **Consented export**: an explicit consent checkbox and a reason produce a JSON file of the customer, sites,
   firewalls (inventory fields), groups, backup metadata, reports and schedules. It contains no credentials, keys,
   secrets or backup content, and is audited (`customer.export`).
4. **Offboard**: type the customer's exact name and a reason. In one transaction:
   - queued commands (pending or sent) for its firewalls are cancelled with the reason, and pending
     maintenance-window update jobs are cancelled;
   - report schedules, integration destinations and probes bound to it are disabled;
   - API tokens of staff whose customer scope is exactly this customer are revoked (staff who also serve other
     customers keep theirs; the staff accounts themselves are listed for review and not changed, because removing
     a user's last scope row would make them unrestricted);
   - report share links are revoked;
   - Connect tenant grants for the customer are deactivated, not deleted; directory links are kept for the record;
   - **agent access is disabled** on every firewall (`firewalls.agent_disabled_at`): `inc/agent_auth.php` refuses
     every agent request (403, audit reason `agent_disabled`) before anything is bound, issued or read, and
     `queue_firewall_command()` refuses new work. A disconnected agent can therefore neither fetch nor replay jobs,
     nor collect new credentials. Pending credential rotations are dropped; the stored credentials are kept
     encrypted on purpose, because clearing them would let an unconfirmed agent be issued new ones under a
     non-mandatory signing mode;
   - the customer is marked inactive and offboarded.
5. **Receipt**: every run stores a receipt (`offboarding_runs`) listing each step, its count and result, the retention
   basis and the staff to review, and writes a `customer.offboard` audit entry. Receipts download as JSON. Running
   offboarding again is safe and reports what, if anything, was left to do.

Nothing of the customer is ever reassigned to another customer: no step changes a `customer_id`, and its firewalls,
reports, backups and history stay with it.

## Limits and what is not built

- Only OPNsense and pfSense firewalls enrolled through the agent; no other vendors and no vendor APIs.
- No credential import of any kind. Firewalls not yet enrolled are prepared as sites and enrolled separately.
- Circuits are notes on the batch row; there is no circuit inventory and firewall WAN fields are not written.
- Time zones are set only on sites the batch creates; existing sites keep theirs (a warning is shown).
- Blueprints are previews only.
- The baseline and first-day report read stored data; they do not collect anything new from a firewall.
- Re-enabling an offboarded firewall's agent has no page: it needs an administrator to clear
  `agent_disabled_at` and re-enrol the firewall (new enrolment token). Onboarding into an offboarded customer is
  refused.
- Offboarding does not close an SSH tunnel session that is already open (sessions expire on their own), does not
  disable staff accounts, and does not notify a Connect peer.
- Tested with synthetic data on a disposable database (simulated agents); not yet run on a production installation.
