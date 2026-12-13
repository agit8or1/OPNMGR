#!/bin/sh
# CI only: give the disposable MariaDB service container a password that exists for this run only, without the
# password ever appearing in a process argument, in the job log or in an artifact.
#
#   scripts/ci/db_credentials.sh setup     before any step that talks to the database
#   scripts/ci/db_credentials.sh cleanup   last step, with `if: always()`
#
# setup:
#   1. Writes ~/.my.cnf (mode 0600) with the bootstrap password the service container was started with
#      (CI_DB_BOOTSTRAP_PASSWORD, a fixed value in the workflow because a service cannot read a step's output).
#   2. Generates a random password, masks it in the log (::add-mask::), and changes the root accounts to it.
#      The ALTER USER statement goes to the client on standard input, not as an argument.
#   3. Rewrites ~/.my.cnf with the new password and stores it in $RUNNER_TEMP/opnmgr-db/password (0600) for the
#      step that writes the application's .env.
#   After this, every mysql client call in the workflow is plain `mysql`, and the bootstrap value no longer opens
#   the database.
# cleanup: removes ~/.my.cnf, the stored password and the checkout's .env.
#
# The container is reachable only from this runner, lives for one job, and holds only test data; this script keeps
# its password out of `ps`, logs and artifacts all the same, so the workflow cannot teach the habit.
set -eu

DIR="${RUNNER_TEMP:-/tmp}/opnmgr-db"
CNF="$HOME/.my.cnf"

write_cnf() {
    # $1 = password. printf is a shell builtin, so the value is not in any process's arguments.
    old=$(umask); umask 077
    printf '[client]\nhost=127.0.0.1\nport=3306\nuser=root\npassword="%s"\n' "$1" > "$CNF"
    umask "$old"
    chmod 600 "$CNF"
}

case "${1:-}" in
setup)
    : "${CI_DB_BOOTSTRAP_PASSWORD:?CI_DB_BOOTSTRAP_PASSWORD is not set}"
    [ -n "${GITHUB_ACTIONS:-}" ] || { echo "refusing: db_credentials.sh is for GitHub Actions runners only" >&2; exit 1; }
    mkdir -p "$DIR"; chmod 700 "$DIR"
    write_cnf "$CI_DB_BOOTSTRAP_PASSWORD"
    new=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
    echo "::add-mask::$new"
    # Root exists as root@'%' (TCP) and root@localhost in the official image; change both that exist.
    printf "ALTER USER IF EXISTS 'root'@'%%' IDENTIFIED BY '%s';\nALTER USER IF EXISTS 'root'@'localhost' IDENTIFIED BY '%s';\nFLUSH PRIVILEGES;\n" "$new" "$new" \
        | mysql
    write_cnf "$new"
    old=$(umask); umask 077
    printf '%s' "$new" > "$DIR/password"
    umask "$old"
    mysql -N -e 'SELECT 1' >/dev/null || { echo "FAIL: cannot connect with the rotated password" >&2; exit 1; }
    if MYSQL_PWD="$CI_DB_BOOTSTRAP_PASSWORD" mysql --no-defaults -h 127.0.0.1 -u root -N -e 'SELECT 1' >/dev/null 2>&1; then
        echo "FAIL: the bootstrap password still opens the database" >&2; exit 1
    fi
    echo "Database password rotated for this run; stored in a private option file."
    ;;
cleanup)
    rm -f "$CNF" "$DIR/password" .env
    rmdir "$DIR" 2>/dev/null || true
    echo "Database credentials removed."
    ;;
*)
    echo "usage: $0 setup|cleanup" >&2; exit 2 ;;
esac
