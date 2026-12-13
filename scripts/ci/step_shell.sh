#!/usr/bin/env bash
# CI only (3.94.0): the shell for every `run:` step of the test jobs (jobs.<id>.defaults.run.shell:
# "bash scripts/ci/step_shell.sh {0}"). It runs the step exactly as GitHub's default bash shell does
# (bash --noprofile --norc -eo pipefail), keeps the step's exit status, and records for scripts/ci/test_report.php:
#   $RUNNER_TEMP/test-results/<n>.script   the step's commands
#   $RUNNER_TEMP/test-results/<n>.log      its output (also shown in the job log, unchanged)
#   $RUNNER_TEMP/test-results/<n>.meta     exit status and duration in seconds
# Steps keep their literal `php tests/<suite>_test.php` lines, which scripts/dev_status.php requires.
set -u
script="$1"
dir="${RUNNER_TEMP:-/tmp}/test-results"
mkdir -p "$dir"
n=$(date +%s%N)
cp "$script" "$dir/$n.script"
start=$(date +%s)
bash --noprofile --norc -eo pipefail "$script" 2>&1 | tee "$dir/$n.log"
rc=${PIPESTATUS[0]}
printf 'rc=%s\nseconds=%s\n' "$rc" "$(( $(date +%s) - start ))" > "$dir/$n.meta"
exit "$rc"
