#!/bin/sh
# Reproducible axe-core run (roadmap item ui.accessibility, docs/ACCESSIBILITY.md).
#
#   scripts/axe_demo.sh [database] [port]     defaults: opnsense_fw_test_axe_demo, 8913
#
# 1. Builds a disposable database from schema.sql and every migration (tests/lib/make_test_db.sh).
# 2. Seeds it with the fictitious demo fleet (scripts/demo_fixture.php, OPNMGR_DEMO=1).
# 3. Gives the demo administrator a random one-run password, turns the MFA requirement off and generates one customer
#    report, in that database only (scripts/axe_demo_prepare.php).
# 4. Serves this checkout with PHP's built-in server on 127.0.0.1 against that database.
# 5. Signs in through the ordinary sign-in form and runs scripts/ui_check.js with UI_AXE=1 at 1440px.
#
# The name must start with opnsense_fw_test (make_test_db.sh refuses anything else) and end with _demo (the demo
# fixture refuses anything else), so this can never reach an installation's database. No sign-in bypass is involved.
# Output: docs/ux/axe-report.json (UI_AXE_REPORT to change it) and the ui_check report (UI_REPORT).
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
NAME="${1:-opnsense_fw_test_axe_demo}"
PORT="${2:-8913}"

case "$NAME" in
    opnsense_fw_test*_demo) ;;
    *) echo "refusing: the database name must start with opnsense_fw_test and end with _demo" >&2; exit 1 ;;
esac
echo "$PORT" | grep -Eq '^[0-9]{4,5}$' || { echo "refusing: bad port" >&2; exit 1; }

"$ROOT/tests/lib/make_test_db.sh" "$NAME"
OPNMGR_DEMO=1 DB_NAME="$NAME" php "$ROOT/scripts/demo_fixture.php"

PASS="axe-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
REPORT=$(DB_NAME="$NAME" AXE_PASS="$PASS" php "$ROOT/scripts/axe_demo_prepare.php")

DB_NAME="$NAME" php -S "127.0.0.1:$PORT" -t "$ROOT" >/dev/null 2>&1 &
SERVER=$!
trap 'kill "$SERVER" 2>/dev/null || true' EXIT INT TERM
for _ in 1 2 3 4 5 6 7 8 9 10; do
    curl -s -o /dev/null "http://127.0.0.1:$PORT/login.php" && break
    sleep 1
done

UI_EXTRA_PAGES="/customer_report.php?id=$REPORT" UI_URL="http://127.0.0.1:$PORT" DEMO_USER=r.okonkwo DEMO_PASS="$PASS" UI_AXE=1 UI_WIDTHS="${UI_WIDTHS:-1440}" \
    node "$ROOT/scripts/ui_check.js"
