# CLAUDE.md

The development rules for this repository live in [AGENTS.md](AGENTS.md) and apply in full to Claude Code.

@AGENTS.md

Most important, and permanent: **before every push, reconcile the change against `docs/roadmap.json`,
run `php scripts/dev_status.php`, and commit the regenerated files in the same commit.** Report
development, testing & validation and production readiness separately
([docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md)): built-but-untested work is developed,
not incomplete; never claim tests or validation that do not exist, and never delete or quietly
rescope a roadmap item. No task is finished until the roadmap is
reconciled and CI passes.

Feature notes live in `docs/`; for the dashboard (widget registry, adding a widget, layouts, templates) see
[docs/DASHBOARD.md](docs/DASHBOARD.md).
