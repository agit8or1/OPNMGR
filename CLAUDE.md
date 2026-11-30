# CLAUDE.md

The development rules for this repository live in [AGENTS.md](AGENTS.md) and apply in full to Claude Code.

@AGENTS.md

Most important, and permanent: **before every push, reconcile the change against `docs/roadmap.json`,
run `php scripts/dev_status.php`, and commit the regenerated files in the same commit.** Never mark
unverified work complete and never delete a roadmap item. No task is finished until the roadmap is
reconciled and CI passes.
