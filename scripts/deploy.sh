#!/bin/sh
# Sync the working copy to the live installation.
#
# --delete is wanted: a file removed here must disappear there, or production
# keeps serving code that no longer exists in the repository.
#
# The exclusions are the things that live in production and must survive it:
#
#   .git    the repository itself
#   keys/   per-firewall SSH private keys, www-data:www-data 0600
#   .env    credentials
#   downloads/manifest.json, downloads/{plugins,pfsense}/*.local.json   this manager's own
#           signed manifest and the records of packages it staged (OPNsense and pfSense).
#   logs/   runtime output. This one was learned the hard way: without it,
#           every deploy overwrote production's logs with whatever stale copies
#           happened to sit in the working tree.
#   node_modules/, .phpstan-cache/   development tools only (3.94.0): the application has no runtime npm
#           dependency. An existing production node_modules/ is left alone (not deleted) and can be removed by hand.
#
# Run the test suite first; this script does not, because a deploy is sometimes
# a rollback.

set -e

SRC="$(cd "$(dirname "$0")/.." && pwd)/"
DEST="/var/www/opnsense/"

if [ ! -d "$DEST" ]; then
    echo "deploy: $DEST does not exist" >&2
    exit 1
fi

# PHP security preflight (3.141.0): the release being deployed checks this host's PHP with its own checker and
# baseline. A vulnerable PHP stops the deploy; OPNMGR_DEPLOY_ALLOW_VULNERABLE_PHP=1 overrides it for an emergency
# rollback (and says so). Installing the PHP fix never depends on a deploy: sudo opnmgr-php-remediate.
if [ -f "${SRC}scripts/php_security_check.php" ]; then
    rc=0
    php "${SRC}scripts/php_security_check.php" --no-store --quiet || rc=$?
    if [ "$rc" -eq 2 ]; then
        php "${SRC}scripts/php_security_check.php" --no-store || true
        if [ "${OPNMGR_DEPLOY_ALLOW_VULNERABLE_PHP:-}" = 1 ]; then
            echo "deploy: WARNING: PHP is vulnerable; deploying anyway (OPNMGR_DEPLOY_ALLOW_VULNERABLE_PHP=1)" >&2
        else
            echo "deploy: PHP on this host is vulnerable or unsupported (above); fix it first: sudo opnmgr-php-remediate" >&2
            echo "deploy: (an emergency rollback can override with OPNMGR_DEPLOY_ALLOW_VULNERABLE_PHP=1)" >&2
            exit 1
        fi
    fi
fi

# 3.152.0: vendor/ is not in git. A pull that raises a library leaves the old one here until composer install runs.
if [ -f "${SRC}scripts/check_libraries.php" ] && ! php "${SRC}scripts/check_libraries.php"; then
    echo "deploy: vendor/ does not match composer.lock (above); run: composer install --no-dev --working-dir=$SRC" >&2
    exit 1
fi

sudo rsync -a --delete \
    --exclude='.git' \
    --exclude='keys/' \
    --exclude='.env' \
    --exclude='logs/' \
    --exclude='node_modules/' \
    --exclude='.phpstan-cache/' \
    --exclude='.claude/' \
    --exclude='/downloads/manifest.json' \
    --exclude='/downloads/plugins/*.local.json' \
    --exclude='/downloads/pfsense/*.local.json' \
    "$SRC" "$DEST"

echo "deployed $(cat "${SRC}VERSION" 2>/dev/null || echo '?') to ${DEST}"

# Anything left differing, excluding the paths above, is drift worth seeing.
if diff -rq --exclude='.git' --exclude='keys' --exclude='.env' --exclude='logs' --exclude='node_modules' --exclude='.phpstan-cache' --exclude='.claude' --exclude='manifest.json' --exclude='*.local.json' \
        "$SRC" "$DEST" >/dev/null 2>&1; then
    echo "drift: none"
else
    echo "drift:"
    diff -rq --exclude='.git' --exclude='keys' --exclude='.env' --exclude='logs' --exclude='node_modules' --exclude='.phpstan-cache' --exclude='.claude' --exclude='manifest.json' --exclude='*.local.json' \
        "$SRC" "$DEST" 2>/dev/null | head -20
fi

# Post-deploy verification: the deployed checker, as the web server, stores the result the System Updates page shows.
if [ -f "${DEST}scripts/php_security_check.php" ]; then
    rc=0
    sudo -u www-data php "${DEST}scripts/php_security_check.php" --quiet || rc=$?
    case "$rc" in
        0) echo "php security: verified and patched" ;;
        1) echo "php security: attention needed (System Updates page)" ;;
        2) echo "php security: VULNERABLE - run: sudo opnmgr-php-remediate" >&2 ;;
        *) echo "php security: could not be verified (rc $rc)" ;;
    esac
fi
