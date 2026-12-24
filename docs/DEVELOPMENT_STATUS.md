# How development status is measured

OPNManager publishes three independent progress indicators. They answer different questions and
are never combined into one percentage:

| Indicator | Question it answers |
|---|---|
| **Development** | How much of the current release is built? |
| **Testing & validation** | How much of it is covered by automated tests, and how much has been proven on a real firewall or installation? |
| **Production readiness** | How much of it is built, tested *and* proven? |

Everything is calculated by `scripts/dev_status.php` from one machine-readable feature inventory,
[`docs/roadmap.json`](roadmap.json). The results are [ROADMAP.md](../ROADMAP.md), the figures in
[`dev-status.json`](dev-status.json), the status images, the three badges and the status block in the
README. Nobody edits those by hand.

## The feature inventory

Each item in `docs/roadmap.json` is one feature or one known deficiency, counted once. It carries
separate fields for each dimension:

| Field | Values | Meaning |
|---|---|---|
| `scope` | `current`, `future`, `validation` | Whether it counts toward this release (below). |
| `development` | `complete`, `substantial`, `partial`, `early`, `none` | How much of the functionality exists. |
| `testLevel` + `tests` | `integration`, `unit`, `none` | The strongest automated tests, which must be suites `.github/workflows/ci.yml` actually runs. |
| `validation` | `production`, `lab`, `none` | Whether it has been proven on a real firewall or the real installation. |
| `readiness` | `ready`, `not_ready` | Whether it is fit to rely on in production. |
| `implementation` | paths | The code that implements it; every path must exist. |
| `note` | text | What works, what does not, and what the evidence is. |
| `blockedBy` | text | Optional: what outside the code stops progress. |
| `reason` | text | Required for `future` and `validation` items: why it is not counted. |

## Development completion

| Level | Credit | Use it when |
|---|---|---|
| Complete | 100% | All functionality is implemented. **This includes features that are not yet tested, not yet validated, not yet reviewed or not yet formally accepted, and features with minor bugs or cosmetic issues.** |
| Substantially implemented | 75% | It works for its main purpose; a secondary part is missing. |
| Partially implemented | 50% | Part of the functionality works; a significant part is missing. |
| Early implementation | 25% | Groundwork only: storage, a page or scaffolding, with the core function missing. |
| Not started | 0% | No working code. |

Development = sum of credits ÷ number of current-release items, rounded down.

A feature is never marked incomplete only because it lacks tests, QA, security review, documentation
review or acceptance. Those show up in the other two indicators. A feature with **fundamentally
missing functionality or a major functional defect** gets partial credit instead. GeoIP blocking is
the example: it stores rules but enforces none, so it is `early`. Placeholders, mock pages, empty
interfaces and non-functional stubs earn no development credit.

## Testing & validation

Each current-release item can earn up to 100 points:

| Evidence | Points |
|---|---|
| Integration tests that CI runs (real MariaDB and real scripts; the firewall side is a fixture, stub or local process) | 50 |
| Unit or fixture tests that CI runs (the alternative to the 50 above) | 25 |
| Validated on a real firewall or the real installation (`production`, or `lab` for a recorded run on a real device) | 50 |

Testing & validation = sum of points ÷ number of current-release items, rounded down.

Simulated tests never count as validation, however thorough they are. A test that CI does not run
counts for nothing. The generator checks every cited suite against `ci.yml`.

### pfSense lab validation (owner decision, 2026-12-23)

The owner decided that recorded runs on the pfSense CE 2.9.2 lab firewall (firewall 12132, a VM on the owner's
network, designated a lab firewall) count as `lab` validation for pfSense items. A pfSense item may therefore claim
`lab`, never `production`, because no production pfSense firewall is managed. CARP/HA items stay at `none` until a
real CARP pair has been available. `tests/dev_status_test.php` enforces both.

## Production readiness

An item is `ready` only when all of these hold. The generator refuses `ready` otherwise.

- it is in the current release;
- development is `complete`;
- at least one test that CI runs covers it;
- it has real validation (`production` or `lab`);
- it is not blocked.

An item that meets every condition can still be held at `not_ready` because of a known problem, which
the note states. Production readiness = ready items ÷ current-release items, rounded down.

## Scope: what counts

- **current**: shipped or in scope for this release, including known deficiencies in shipped code
  (for example TOTP replay protection). These are the only items in the percentages.
- **future**: later releases, optional enhancements, aspirational and long-term items (SSO, a public
  API, a rule editor, new connectors). They are listed in ROADMAP.md but never counted, so adding
  ideas to the roadmap cannot lower the current figures.
- **validation**: prerequisites such as a CARP pair, a pfSense device or a recorded test plan. They
  are not features. Their absence already shows as missing validation on the items they would
  validate, so counting them again would count the same gap twice.

## Guards against inflation and deflation

- Every credit must point at evidence: implementation paths that exist, tests that CI runs, a note
  describing real validation. Nothing is inferred, and automation never marks anything tested or
  validated.
- Items are never deleted. CI fails a change that removes one.
- Moving a current item to `future` or `validation` needs a commit trailer,
  `Roadmap-rescope: <item-id> - <reason>`, so shrinking the scope cannot quietly raise the figures.
- Regressions in development level or readiness are reported in CI output.
- All figures round down.

## Automation

On every push and pull request, CI runs `php scripts/dev_status.php --check` (inventory valid, every
generated file current) and `--reconcile` (no removal, no unannounced rescope, product code never
changes without a roadmap change or a `Roadmap:` trailer). The `Development status` workflow
recalculates everything independently on every branch, including the default branch, and publishes
the figures in its job summary. If `main` were ever stale, it would push the regenerated files to a
review branch and fail; it never pushes to `main`. See [AGENTS.md](../AGENTS.md) for the
contributor rules.

## History

Until 3.82.1 the project published a single "complete" percentage that counted only items proven
on a real firewall *and* covered by CI (34% at 3.82.0). Implemented features awaiting
validation were counted as incomplete, which mixed development with verification. Schema 2 of the
inventory separates the two.
