#!/bin/bash
# OPNManager one-command installer for a fresh Ubuntu 24.04 host.
#
#   sudo scripts/install.sh [options]          run from a checkout of OPNManager
#   sudo scripts/install.sh --dry-run          show what would be done, change nothing
#
# What it does, in order (each step checks first and only changes what is missing,
# so re-running it upgrades or repairs an installation without losing data):
#
#    1. checks the OS, root and the checkout it is run from
#    2. installs nginx, PHP-FPM with the extensions the code uses, MariaDB (or uses
#       an existing MySQL/MariaDB) and the tools the manager calls (apt only)
#    3. creates the non-web owner account of the code (default: opnmgr)
#    4. copies the code to /var/www/opnsense (tracked files only when run from a git
#       checkout) and the Composer dependencies from vendor/
#    5. sets ownership: code owned by the owner account, readable by www-data;
#       www-data may write only logs/, backups/, diagnostics/, keys/, downloads/
#       and the data directories outside the document root
#    6. writes .env (0640 owner:www-data) with a random database password, then
#       generates OPNMGR_MASTER_KEY and the release signing key with the project's
#       own scripts. Existing values are never replaced.
#    7. creates the database and a user with rights on that database only, loads
#       database/schema.sql on a fresh database, then runs scripts/migrate.php
#    8. installs the validating sudo wrappers, sudoers rules and /etc/cron.d jobs
#       from deploy/
#    9. writes the nginx site: a self-signed certificate by default, an existing
#       certificate with --tls-cert/--tls-key, or Let's Encrypt with --certbot
#   10. creates the first administrator (password prompted, taken from the
#       environment, or generated and printed once)
#   11. stages the agent package (built from this checkout by default) and signs
#       downloads/manifest.json
#
# It never downloads and runs code from the internet. The only network access is
# apt, plus certbot with --certbot, Composer with --composer and the GitHub agent
# release with --agent-source release, each only when asked for.
#
# Options (each has an environment variable for --non-interactive use):
#   --dry-run                       print the plan; change nothing
#   --non-interactive, --yes        never prompt (also when stdin is not a terminal)
#   --hostname NAME                 OPNMGR_HOSTNAME       manager DNS name (default: hostname -f)
#   --owner USER                    OPNMGR_OWNER          owner of the code (default: opnmgr)
#   --db-name NAME                  OPNMGR_DB_NAME        default opnsense_fw
#   --db-user NAME                  OPNMGR_DB_USER        default opnsense_user
#   --db-server mariadb|mysql       OPNMGR_DB_SERVER      server to install if none is (default mariadb)
#   --admin-user NAME               OPNMGR_ADMIN_USER     default admin
#   --admin-email ADDRESS           OPNMGR_ADMIN_EMAIL    optional
#                                   OPNMGR_ADMIN_PASSWORD (environment only, never an argument)
#   --tls-cert FILE --tls-key FILE  OPNMGR_TLS_CERT / OPNMGR_TLS_KEY   use an existing certificate
#   --certbot --certbot-email ADDR  OPNMGR_CERTBOT_EMAIL  request a Let's Encrypt certificate
#   --agent-source local|release|import:DIR|skip   OPNMGR_AGENT_SOURCE (default local)
#   --composer                      run composer install if vendor/ is missing (packagist.org)
#   --skip-packages                 do not run apt (everything must already be installed; PHP is still
#                                   verified, and a vulnerable PHP stops the installation)
#   --mysql-defaults-file FILE      OPNMGR_MYSQL_DEFAULTS_FILE  root credentials when root has no socket login
#   --php-version X.Y               OPNMGR_PHP_VERSION    override the PHP version for this release
#
# OPNMGR_INSTALL_SANDBOX=<dir> is for tests/installer_test.php only: every system
# path is placed under <dir> and the root check is skipped. Nothing outside <dir>
# is written, so it cannot be used to change a real host.

set -euo pipefail
umask 022

TARGET=/var/www/opnsense
SB="${OPNMGR_INSTALL_SANDBOX:-}"
SRC="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
MANAGED_MARK="# Managed by scripts/install.sh (OPNManager)."

DRY_RUN=0
INTERACTIVE=1
[ -t 0 ] || INTERACTIVE=0
HOSTNAME_ARG="${OPNMGR_HOSTNAME:-}"
OWNER="${OPNMGR_OWNER:-opnmgr}"
DB_NAME_ARG="${OPNMGR_DB_NAME:-}"
DB_USER_ARG="${OPNMGR_DB_USER:-}"
DB_SERVER="${OPNMGR_DB_SERVER:-mariadb}"
ADMIN_USER="${OPNMGR_ADMIN_USER:-admin}"
ADMIN_EMAIL="${OPNMGR_ADMIN_EMAIL:-}"
TLS_CERT="${OPNMGR_TLS_CERT:-}"
TLS_KEY="${OPNMGR_TLS_KEY:-}"
CERTBOT=0
CERTBOT_EMAIL="${OPNMGR_CERTBOT_EMAIL:-}"
AGENT_SOURCE="${OPNMGR_AGENT_SOURCE:-local}"
COMPOSER=0
SKIP_PACKAGES=0
MYSQL_DEFAULTS="${OPNMGR_MYSQL_DEFAULTS_FILE:-}"
PHP_VERSION="${OPNMGR_PHP_VERSION:-}"

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

need_arg() { if [ $# -lt 2 ] || [ -z "$2" ]; then die "$1 needs a value"; fi; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --non-interactive|--yes|-y) INTERACTIVE=0 ;;
        --hostname) need_arg "$@"; HOSTNAME_ARG=$2; shift ;;
        --owner) need_arg "$@"; OWNER=$2; shift ;;
        --db-name) need_arg "$@"; DB_NAME_ARG=$2; shift ;;
        --db-user) need_arg "$@"; DB_USER_ARG=$2; shift ;;
        --db-server) need_arg "$@"; DB_SERVER=$2; shift ;;
        --admin-user) need_arg "$@"; ADMIN_USER=$2; shift ;;
        --admin-email) need_arg "$@"; ADMIN_EMAIL=$2; shift ;;
        --admin-password*) die "pass the administrator password in OPNMGR_ADMIN_PASSWORD or at the prompt, never as an argument" ;;
        --tls-cert) need_arg "$@"; TLS_CERT=$2; shift ;;
        --tls-key) need_arg "$@"; TLS_KEY=$2; shift ;;
        --certbot) CERTBOT=1 ;;
        --certbot-email) need_arg "$@"; CERTBOT_EMAIL=$2; shift ;;
        --agent-source) need_arg "$@"; AGENT_SOURCE=$2; shift ;;
        --composer) COMPOSER=1 ;;
        --skip-packages) SKIP_PACKAGES=1 ;;
        --mysql-defaults-file) need_arg "$@"; MYSQL_DEFAULTS=$2; shift ;;
        --php-version) need_arg "$@"; PHP_VERSION=$2; shift ;;
        -h|--help) usage 0 ;;
        *) warn "unknown option: $1"; usage 2 ;;
    esac
    shift
done

# A path on the host (or inside the test sandbox).
p() { printf '%s%s' "$SB" "$1"; }

T="$(p "$TARGET")"

# --- primitives: every change goes through these, so --dry-run changes nothing ---

# run <command...>: execute, or print it under --dry-run. Never pass a secret here.
run() {
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] $*"
        return 0
    fi
    "$@"
}

# as_owner <command...>: run as the code owner (PHP scripts read and append to .env).
as_owner() {
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] as $OWNER: $*"
        return 0
    fi
    runuser -u "$OWNER" -- "$@"
}

# ensure_dir <dir> <mode> <owner> <group>
ensure_dir() {
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] directory $1 ($2 $3:$4)"
        return 0
    fi
    mkdir -p -- "$1"
    chmod "$2" -- "$1"
    chown "$3:$4" -- "$1"
}

# put_file <dest> <mode> <owner> <group>: content from stdin, replaced atomically.
# The temporary file is created 0600 (mktemp), so a secret is never readable by others.
put_file() {
    local dest=$1 mode=$2 own=$3 grp=$4 tmp
    if [ "$DRY_RUN" = 1 ]; then
        cat >/dev/null
        note "[dry-run] write $dest ($mode $own:$grp)"
        return 0
    fi
    mkdir -p -- "$(dirname -- "$dest")"
    tmp="$(mktemp "$(dirname -- "$dest")/.opnmgr-install.XXXXXX")"
    cat >"$tmp"
    chmod "$mode" -- "$tmp"
    chown "$own:$grp" -- "$tmp"
    mv -f -- "$tmp" "$dest"
}

# copy_file <src> <dest> <mode> <owner> <group>
copy_file() { put_file "$2" "$3" "$4" "$5" <"$1"; }

# random_secret: 32 alphanumeric characters from the kernel CSPRNG. Built in a pipe,
# never on a command line.
random_secret() {
    local s=''
    while [ "${#s}" -lt 32 ]; do
        s="$s$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
    done
    printf '%s' "${s:0:32}"
}

# env_get <KEY> <file>: last KEY=value in a .env file, without surrounding quotes.
env_get() {
    [ -f "$2" ] || return 0
    local v
    v="$(grep -E "^[[:space:]]*$1[[:space:]]*=" "$2" | tail -n 1 | cut -d= -f2-)" || true
    v="${v#"${v%%[![:space:]]*}"}"
    v="${v%"${v##*[![:space:]]}"}"
    case "$v" in
        \"*\") v="${v#\"}"; v="${v%\"}" ;;
        \'*\') v="${v#\'}"; v="${v%\'}" ;;
    esac
    printf '%s' "$v"
}

ask() { # ask <prompt> <default> -> answer on stdout
    local a=''
    if [ "$INTERACTIVE" = 1 ]; then
        printf '%s [%s]: ' "$1" "$2" >/dev/tty
        IFS= read -r a </dev/tty || a=''
    fi
    printf '%s' "${a:-$2}"
}

# mysql as the server's root account; SQL always arrives on stdin.
mysql_root() {
    if [ -n "$MYSQL_DEFAULTS" ]; then
        mysql --defaults-extra-file="$MYSQL_DEFAULTS" -u root "$@"
    else
        mysql -u root "$@"
    fi
}
# sql_value <query>: first column of the first row, or nothing; never fails (callers check).
sql_value() { { printf '%s\n' "$1" | mysql_root -N -B 2>/dev/null || true; } | head -n 1; }

valid_ident()    { [[ "$1" =~ ^[A-Za-z0-9_]{1,32}$ ]]; }
valid_hostname() { [[ ${#1} -le 253 && "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]; }
valid_email()    { [[ ${#1} -le 254 && "$1" =~ ^[A-Za-z0-9._%+-]+@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]; }

# =============================================================================
step "1/11 Checks"
# =============================================================================
if [ -z "$SB" ] && [ "$(id -u)" -ne 0 ]; then
    if [ "$DRY_RUN" = 1 ]; then
        warn "not running as root: the plan below may be incomplete"
    else
        die "run as root (sudo $0)"
    fi
fi
for f in VERSION config.php inc/env.php database/schema.sql scripts/migrate.php deploy/sudoers-opnsense-manager; do
    [ -e "$SRC/$f" ] || die "$SRC does not look like an OPNManager checkout (missing $f)"
done
VERSION="$(tr -d '[:space:]' <"$SRC/VERSION")"
say "OPNManager $VERSION from $SRC"

OS_ID="$(env_get ID "$(p /etc/os-release)")"
OS_VER="$(env_get VERSION_ID "$(p /etc/os-release)")"
case "$OS_ID $OS_VER" in
    "ubuntu 24.04") : "${PHP_VERSION:=8.3}" ;;
    "ubuntu 22.04")
        [ -n "$PHP_VERSION" ] || die "Ubuntu 22.04 has PHP 8.1, and OPNManager needs PHP 8.3 or newer since 3.152.0: upgrade the host to Ubuntu 24.04 first (docs/UPGRADING.md)"
        warn "Ubuntu 22.04 has no PHP $PHP_VERSION of its own; continuing as requested" ;;
    *) [ -n "$PHP_VERSION" ] || die "unsupported OS '$OS_ID $OS_VER': Ubuntu 24.04 is required (or set --php-version to try anyway)"
       warn "untested OS '$OS_ID $OS_VER'; continuing with PHP $PHP_VERSION as requested" ;;
esac
[[ "$PHP_VERSION" =~ ^[0-9]+\.[0-9]+$ ]] || die "invalid PHP version '$PHP_VERSION'"
PHP_MINIMUM=8.3   # composer.json "php"; config/php_security_baseline.json application_minimum
[ "$(printf '%s\n' "$PHP_MINIMUM" "$PHP_VERSION" | sort -V | head -n1)" = "$PHP_MINIMUM" ] \
    || die "PHP $PHP_VERSION is too old: OPNManager needs PHP $PHP_MINIMUM or newer"
say "Ubuntu $OS_VER, PHP $PHP_VERSION"

if ! valid_ident "$OWNER" || [ "$OWNER" = root ] || [ "$OWNER" = www-data ]; then
    die "--owner must be a plain account name other than root and www-data"
fi
case "$DB_SERVER" in mariadb|mysql) ;; *) die "--db-server must be mariadb or mysql" ;; esac
case "$AGENT_SOURCE" in local|release|skip|import:?*) ;; *) die "--agent-source must be local, release, import:<dir> or skip" ;; esac
if [ -n "$TLS_CERT$TLS_KEY" ]; then
    if [ -z "$TLS_CERT" ] || [ -z "$TLS_KEY" ]; then die "--tls-cert and --tls-key go together"; fi
    [ "$CERTBOT" = 0 ] || die "--certbot cannot be combined with --tls-cert"
    [ -r "$(p "$TLS_CERT")" ] && [ -r "$(p "$TLS_KEY")" ] || [ "$DRY_RUN" = 1 ] \
        || die "cannot read $TLS_CERT or $TLS_KEY"
fi

ENV_FILE="$T/.env"
EXISTING_ENV=0
[ -f "$ENV_FILE" ] && EXISTING_ENV=1

# An existing installation's .env decides the database; arguments only apply to a new one.
DB_NAME="$(env_get DB_NAME "$ENV_FILE")"; DB_NAME="${DB_NAME:-${DB_NAME_ARG:-opnsense_fw}}"
DB_USER="$(env_get DB_USER "$ENV_FILE")"; DB_USER="${DB_USER:-${DB_USER_ARG:-opnsense_user}}"
DB_HOST="$(env_get DB_HOST "$ENV_FILE")"; DB_HOST="${DB_HOST:-localhost}"
if [ -n "$DB_NAME_ARG" ] && [ "$DB_NAME_ARG" != "$DB_NAME" ]; then
    warn "--db-name $DB_NAME_ARG ignored: the existing .env uses $DB_NAME"
fi
valid_ident "$DB_NAME" || die "invalid database name '$DB_NAME'"
valid_ident "$DB_USER" || die "invalid database user '$DB_USER'"
case "$DB_HOST" in localhost|127.0.0.1) ;; *) die "DB_HOST=$DB_HOST: the installer manages a local database only" ;; esac

APP_URL="$(env_get APP_URL "$ENV_FILE")"
if [ -z "$HOSTNAME_ARG" ] && [ -n "$APP_URL" ]; then
    HOSTNAME_ARG="${APP_URL#*://}"; HOSTNAME_ARG="${HOSTNAME_ARG%%[/:]*}"
fi
if [ -z "$HOSTNAME_ARG" ]; then
    HOSTNAME_ARG="$(ask 'Manager host name (DNS name firewalls will use)' "$(hostname -f 2>/dev/null || hostname)")"
fi
MGR_HOST="$HOSTNAME_ARG"
valid_hostname "$MGR_HOST" || die "invalid host name '$MGR_HOST'"
[ -n "$APP_URL" ] || APP_URL="https://$MGR_HOST"

if [ "$CERTBOT" = 1 ]; then
    valid_email "$CERTBOT_EMAIL" || die "--certbot needs --certbot-email with a valid address"
    [[ "$MGR_HOST" == *.* ]] || die "--certbot needs a public DNS name, not '$MGR_HOST'"
fi
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9._@-]{1,64}$ ]] || die "invalid administrator name '$ADMIN_USER'"
[ -z "$ADMIN_EMAIL" ] || valid_email "$ADMIN_EMAIL" || die "invalid administrator email '$ADMIN_EMAIL'"

IS_GIT=0
if command -v git >/dev/null 2>&1 && git -C "$SRC" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    IS_GIT=1
fi
SAME_TREE=0
[ "$SRC" = "$T" ] && SAME_TREE=1

say "Target:   $TARGET$([ -n "$SB" ] && printf ' (sandbox %s)' "$SB")"
say "Host:     $MGR_HOST ($APP_URL)"
say "Database: $DB_NAME as $DB_USER@localhost"
say "Owner:    $OWNER (code), www-data (web server)"
[ "$EXISTING_ENV" = 1 ] && say "Existing installation found: secrets and data are kept; this run upgrades and repairs."
[ "$DRY_RUN" = 1 ] && say "Dry run: nothing will be changed."

if [ "$INTERACTIVE" = 1 ] && [ "$DRY_RUN" = 0 ]; then
    [ "$(ask 'Proceed?' 'y/N')" = y ] || die "cancelled"
fi

# =============================================================================
step "2/11 Packages"
# =============================================================================
PV="$PHP_VERSION"
# Extensions: pdo_mysql (mysql), dom/simplexml/xmlwriter/xmlreader (xml), gd (logos, PDF
# charts), curl (feeds, integrations, AI providers), mbstring, intl (idn_to_ascii).
# sodium, openssl, ctype, posix, pcntl, json and zlib are in php-common/php-cli.
PKGS=(nginx "php$PV-fpm" "php$PV-cli" "php$PV-mysql" "php$PV-xml" "php$PV-gd" "php$PV-curl"
      "php$PV-mbstring" "php$PV-intl"
      openssl openssh-client sshpass rsync cron sudo ca-certificates curl git iputils-ping traceroute)
# have_server <binary>: is a database server already installed?
have_server() {
    if [ -n "$SB" ]; then [ -x "$(p "/usr/sbin/$1")" ]; return; fi
    command -v "$1" >/dev/null 2>&1 || [ -x "/usr/sbin/$1" ]
}
DB_SVC=''
if have_server mariadbd; then
    DB_SVC=mariadb
elif have_server mysqld; then
    DB_SVC=mysql
else
    DB_SVC="$DB_SERVER"
    if [ "$DB_SERVER" = mariadb ]; then PKGS+=(mariadb-server mariadb-client); else PKGS+=(mysql-server mysql-client); fi
fi
[ "$CERTBOT" = 1 ] && PKGS+=(certbot python3-certbot-nginx)
[ "$COMPOSER" = 1 ] && PKGS+=(composer)

MISSING=()
for pkg in "${PKGS[@]}"; do
    if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed'; then
        MISSING+=("$pkg")
    fi
done
if [ "${#MISSING[@]}" -eq 0 ]; then
    note "all ${#PKGS[@]} packages are installed"
elif [ "$SKIP_PACKAGES" = 1 ]; then
    die "--skip-packages, but these are missing: ${MISSING[*]}"
else
    note "installing: ${MISSING[*]}"
    run env DEBIAN_FRONTEND=noninteractive apt-get update -q
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "${MISSING[@]}"
fi
PHP_BIN=php
FPM_SOCK="/run/php/php$PV-fpm.sock"

# PHP security (3.141.0, docs/PHP_SECURITY.md). The packages above were only checked for presence: an installed but
# vulnerable PHP passed. Installed PHP packages of this branch are now upgraded within the branch from the repositories
# APT trusts (existing configuration kept), and scripts/php_security_check.php verifies the result by package revision
# and origin before any code is deployed. A red verdict stops the installation; --skip-packages still verifies.
phpsec_check() { OPNMGR_INSTALL_SANDBOX="$SB" "$PHP_BIN" "$SRC/scripts/php_security_check.php" --no-store --branch "$PV" "$@"; }
PHPSEC_FIX="sudo bash $SRC/deploy/opnmgr-php-remediate (or: sudo apt-get update && sudo apt-get install --only-upgrade 'php$PV*')"
php_pkgs_installed() {
    dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' "php$PV" "php$PV-*" 2>/dev/null \
        | awk '$2 ~ /^.i/ {print $1}' | grep -E "^php${PV//./\\.}(-[a-z0-9.+-]+)?$" || true
}
FPM_BEFORE="$(dpkg-query -W -f='${Version}' "php$PV-fpm" 2>/dev/null || true)"
PHPFPM_CHANGED=0
if ! command -v "$PHP_BIN" >/dev/null 2>&1; then
    [ "$DRY_RUN" = 1 ] || die "the PHP CLI is missing after the package step"
    note "[dry-run] PHP security check of php$PV once the packages are installed"
elif [ "$SKIP_PACKAGES" = 1 ]; then
    note "PHP security: verifying only (--skip-packages)"
    rc=0; phpsec_check || rc=$?
    [ "$rc" -ne 2 ] || die "PHP is vulnerable or unsupported (above) and --skip-packages forbids upgrading it; run: $PHPSEC_FIX"
    [ "$rc" -ne 3 ] || warn "the PHP packages could not be verified (above)"
else
    mapfile -t PHP_INSTALLED < <(php_pkgs_installed)
    if [ "${#MISSING[@]}" -eq 0 ]; then
        run env DEBIAN_FRONTEND=noninteractive apt-get update -q
    fi
    if [ "${#PHP_INSTALLED[@]}" -gt 0 ]; then
        note "PHP security: upgrading the installed php$PV packages within the branch"
        run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --only-upgrade \
            -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef "${PHP_INSTALLED[@]}" \
            || die "the PHP security updates could not be installed (apt output above); run: $PHPSEC_FIX"
    fi
    rc=0; phpsec_check || rc=$?
    if [ "$rc" -eq 2 ]; then
        if [ "$DRY_RUN" = 1 ]; then
            warn "[dry-run] PHP is vulnerable now; the upgrade above would run first, and the installation stops if it does not fix it"
        else
            die "the required PHP security fixes could not be installed or verified (above); the installation stopped before deploying code. Run: $PHPSEC_FIX"
        fi
    fi
    [ "$rc" -ne 3 ] || warn "the PHP packages could not be verified (above)"
fi
[ "$(dpkg-query -W -f='${Version}' "php$PV-fpm" 2>/dev/null || true)" = "$FPM_BEFORE" ] || PHPFPM_CHANGED=1

# =============================================================================
step "3/11 Owner account"
# =============================================================================
if getent passwd "$OWNER" >/dev/null 2>&1; then
    note "$OWNER exists"
else
    run useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$OWNER"
fi
getent passwd www-data >/dev/null 2>&1 || [ "$DRY_RUN" = 1 ] || die "the www-data account is missing (is nginx installed?)"

# =============================================================================
step "4/11 Code"
# =============================================================================
# Runtime state that lives in the target and must survive every re-run.
RSYNC_EXCLUDES=(--exclude=/.git --exclude=/.env --exclude=/.env.* --exclude=/keys/ --exclude=/logs/
    --exclude=/backups/ --exclude=/diagnostics/ --exclude=/COMMIT --exclude=/vendor/
    --exclude=/node_modules/ --exclude=/.phpstan-cache/ --exclude=/.claude/
    --exclude=/downloads/manifest.json --exclude='/downloads/plugins/os-opnmanager-agent-*'
    --exclude='/downloads/plugins/*.local.json' --exclude='/downloads/pfsense/')
if [ "$SAME_TREE" = 1 ]; then
    note "running from $TARGET itself: no copy"
elif [ "$IS_GIT" = 1 ]; then
    note "copying the files git tracks in $SRC (a clone's contents, no local leftovers)"
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] rsync -a --delete <tracked files of $SRC> $T/"
    else
        STAGE="$(mktemp -d)"
        trap 'rm -rf -- "$STAGE"' EXIT
        git -C "$SRC" ls-files -co --exclude-standard -z | rsync -a --from0 --files-from=- "$SRC/" "$STAGE/"
        mkdir -p -- "$T"
        rsync -a --delete "${RSYNC_EXCLUDES[@]}" "$STAGE/" "$T/"
    fi
else
    run mkdir -p -- "$T"
    run rsync -a --delete "${RSYNC_EXCLUDES[@]}" "$SRC/" "$T/"
fi

# Composer dependencies live in the checkout, so the in-app update (which syncs the
# checkout here) carries them too.
# A checkout that was only pulled keeps its old libraries (3.152.0): compare them with composer.lock.
LIB_DRIFT=''
if [ -f "$SRC/vendor/autoload.php" ] && command -v "$PHP_BIN" >/dev/null 2>&1; then
    LIB_DRIFT="$("$PHP_BIN" "$SRC/scripts/check_libraries.php" | paste -sd, - || true)"
fi
if [ -n "$LIB_DRIFT" ] && [ "$COMPOSER" = 0 ]; then
    warn "vendor/ does not match composer.lock: $LIB_DRIFT. Run 'composer install --no-dev' in $SRC and re-run, or add --composer"
fi
if [ "$COMPOSER" = 1 ] && { [ ! -f "$SRC/vendor/autoload.php" ] || [ -n "$LIB_DRIFT" ]; }; then
    note "composer install --no-dev in $SRC (downloads from packagist.org, as requested)"
    SRC_OWNER="$(stat -c %U "$SRC")"
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] as $SRC_OWNER: composer install --no-dev --no-interaction --working-dir=$SRC"
    else
        CHOME="$(mktemp -d)"
        chown "$SRC_OWNER" -- "$CHOME"
        runuser -u "$SRC_OWNER" -- env COMPOSER_HOME="$CHOME" composer install --no-dev --no-interaction --no-progress --working-dir="$SRC"
        rm -rf -- "$CHOME"
    fi
fi
if [ -f "$SRC/vendor/autoload.php" ] || { [ "$COMPOSER" = 1 ] && [ "$DRY_RUN" = 1 ]; }; then
    if [ "$SAME_TREE" = 0 ]; then
        note "Composer dependencies from $SRC/vendor"
        run rsync -a --delete "$SRC/vendor/" "$T/vendor/"
    fi
elif [ -f "$T/vendor/autoload.php" ]; then
    note "Composer dependencies already present in $TARGET/vendor"
elif [ "$DRY_RUN" = 1 ]; then
    warn "vendor/ is missing: the real run stops here unless you add --composer or run composer install --no-dev first"
else
    die "vendor/ is missing. Run 'composer install --no-dev' in $SRC first, or re-run with --composer (downloads from packagist.org)."
fi
if [ "$IS_GIT" = 1 ] && [ "$SAME_TREE" = 0 ]; then
    git -C "$SRC" rev-parse HEAD 2>/dev/null | put_file "$T/COMMIT" 0644 www-data www-data
fi

# =============================================================================
step "5/11 Ownership and data directories"
# =============================================================================
# Code: owner-owned, world-readable (www-data reads it), never writable by the web server.
# The directories the application writes are excluded so files it created keep their owner.
if [ "$DRY_RUN" = 1 ]; then
    note "[dry-run] chown -R $OWNER:$OWNER $T; chmod -R u+rwX,go+rX,go-w (except logs/ backups/ diagnostics/ keys/ .env COMMIT)"
else
    code_files() {
        find "$T" \( -path "$T/logs" -o -path "$T/backups" -o -path "$T/diagnostics" -o -path "$T/keys" \
                     -o -path "$T/.env" -o -path "$T/COMMIT" -o -path "$T/.git" \) -prune -o "$@"
    }
    code_files -exec chown -h "$OWNER:$OWNER" {} +
    # Symbolic links are skipped: chmod would follow them out of the tree.
    code_files ! -type l -exec chmod u+rwX,go+rX,go-w {} +
fi
ensure_dir "$T/logs"          2770 "$OWNER" www-data
ensure_dir "$T/backups"       2770 "$OWNER" www-data
ensure_dir "$T/diagnostics"   2770 "$OWNER" www-data
ensure_dir "$T/keys"          0700 www-data www-data
# Agent packages uploaded on Add Firewall and the re-signed manifest are written by www-data.
ensure_dir "$T/downloads"         2775 "$OWNER" www-data
ensure_dir "$T/downloads/plugins" 2775 "$OWNER" www-data
# Outside the document root (paths the code uses).
ensure_dir "$(p /etc/opnmgr)"                0755 root root
ensure_dir "$(p /etc/opnmgr/keys)"           0700 www-data www-data
ensure_dir "$(p /var/lib/opnmgr)"            0755 www-data www-data
ensure_dir "$(p /var/lib/opnmgr/backups)"    0750 www-data www-data
ensure_dir "$(p /var/lib/opnmgr/reports)"    0750 www-data www-data
ensure_dir "$(p /var/backups/opnmanager)"    0750 www-data www-data
ensure_dir "$(p /var/log/opnmgr)"            2775 root www-data
ensure_dir "$(p /etc/nginx/tunnel-proxies)"  0755 www-data www-data
if [ ! -e "$(p /etc/opnmgr/known_hosts)" ]; then
    put_file "$(p /etc/opnmgr/known_hosts)" 0640 www-data www-data </dev/null
fi

# =============================================================================
step "6/11 Configuration (.env) and keys"
# =============================================================================
DB_PASS="$(env_get DB_PASS "$ENV_FILE")"
if [ "$EXISTING_ENV" = 0 ]; then
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] write $ENV_FILE (0640 $OWNER:www-data) with DB_HOST, DB_NAME, DB_USER, a new random DB_PASS and APP_URL (the settings the code reads)"
    else
        DB_PASS="$(random_secret)"
        {
            printf '# OPNManager configuration, written by scripts/install.sh on %s.\n' "$(date -u +%Y-%m-%d)"
            printf '# Keep it private (0640 %s:www-data). Back it up: the keys below cannot be recovered.\n' "$OWNER"
            printf 'DB_HOST=localhost\nDB_NAME=%s\nDB_USER=%s\nDB_PASS=%s\n' "$DB_NAME" "$DB_USER" "$DB_PASS"
            printf 'APP_URL=%s\n' "$APP_URL"
        } | put_file "$ENV_FILE" 0640 "$OWNER" www-data
    fi
else
    note ".env exists: existing values are kept"
    ADD=''
    if [ -z "$DB_PASS" ]; then
        if [ "$DRY_RUN" = 0 ]; then DB_PASS="$(random_secret)"; fi
        ADD="${ADD}DB_PASS=${DB_PASS}"$'\n'
        note "adding a new DB_PASS (the database user's password is set to it below)"
    fi
    for kv in "DB_HOST=$DB_HOST" "DB_NAME=$DB_NAME" "DB_USER=$DB_USER" "APP_URL=$APP_URL"; do
        if [ -z "$(env_get "${kv%%=*}" "$ENV_FILE")" ]; then
            ADD="$ADD$kv"$'\n'
            note "adding ${kv%%=*}"
        fi
    done
    if [ -n "$ADD" ]; then
        if [ "$DRY_RUN" = 1 ]; then
            note "[dry-run] append the missing settings to $ENV_FILE"
        else
            printf '\n# Added by scripts/install.sh on %s\n%s' "$(date -u +%Y-%m-%d)" "$ADD" >>"$ENV_FILE"
        fi
    fi
    run chown "$OWNER:www-data" "$ENV_FILE"
    run chmod 0640 "$ENV_FILE"
fi
# Both scripts append only when the key is missing and never rotate an existing one.
as_owner "$PHP_BIN" "$T/scripts/generate_master_key.php"
as_owner "$PHP_BIN" "$T/scripts/sign_release.php" --generate-key
run chown "$OWNER:www-data" "$ENV_FILE"
run chmod 0640 "$ENV_FILE"

# =============================================================================
step "7/11 Database"
# =============================================================================
run systemctl enable --now "$DB_SVC"
DB_READY=1
if [ "$DRY_RUN" = 1 ]; then
    if ! command -v mysql >/dev/null 2>&1 || [ "$(sql_value 'SELECT 1;')" != 1 ]; then
        DB_READY=0
        note "database server not reachable yet: assuming a new database"
    fi
fi
HAS_SCHEMA=0
if [ "$DB_READY" = 1 ]; then
    [ "$(sql_value 'SELECT 1;')" = 1 ] || die "cannot connect to the database server as root (use --mysql-defaults-file if root needs a password)"
    HAS_SCHEMA="$(sql_value "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='$DB_NAME' AND TABLE_NAME='users';")"
fi
if [ "${HAS_SCHEMA:-0}" -ge 1 ]; then
    note "database $DB_NAME has the schema: kept as is (migrations run below)"
else
    note "loading database/schema.sql into $DB_NAME"
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] sed <retarget to $DB_NAME> database/schema.sql | mysql -u root"
    else
        # schema.sql creates and selects `opnsense_fw`; retarget both statements.
        sed -e "s/^CREATE DATABASE IF NOT EXISTS \`opnsense_fw\`/CREATE DATABASE IF NOT EXISTS \`$DB_NAME\`/" \
            -e "s/^USE \`opnsense_fw\`;/USE \`$DB_NAME\`;/" "$SRC/database/schema.sql" | mysql_root
    fi
fi
# Rights on this one database only: data, plus the DDL scripts/migrate.php needs.
# No global privileges and no GRANT OPTION. The password travels on stdin.
note "database user $DB_USER@localhost (rights on $DB_NAME only)"
if [ "$DRY_RUN" = 1 ]; then
    note "[dry-run] CREATE USER IF NOT EXISTS / ALTER USER / GRANT on \`$DB_NAME\`.* (via stdin)"
else
    printf "CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s';\nALTER USER '%s'@'localhost' IDENTIFIED BY '%s';\nGRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES, CREATE TEMPORARY TABLES, LOCK TABLES, CREATE ROUTINE, ALTER ROUTINE, EXECUTE, CREATE VIEW, SHOW VIEW, TRIGGER ON \`%s\`.* TO '%s'@'localhost';\nFLUSH PRIVILEGES;\n" \
        "$DB_USER" "$DB_PASS" "$DB_USER" "$DB_PASS" "$DB_NAME" "$DB_USER" | mysql_root
fi
as_owner "$PHP_BIN" "$T/scripts/migrate.php"

# =============================================================================
step "8/11 sudo wrappers, sudoers and scheduled jobs"
# =============================================================================
for w in nginx certbot fail2ban service; do
    copy_file "$SRC/deploy/opnmgr-$w-wrapper" "$(p /usr/local/sbin/opnmgr-$w-wrapper)" 0755 root root
done
# sudoers is checked by visudo before it is put in place; a broken file would lock sudo.
install_sudoers() { # <source file> <name>
    local dest
    dest="$(p "/etc/sudoers.d/$2")"
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] visudo -cf, then write $dest (0440 root:root)"
        return 0
    fi
    local tmp
    tmp="$(mktemp)"
    cat "$1" >"$tmp"
    visudo -cf "$tmp" >/dev/null || { rm -f -- "$tmp"; die "visudo rejected $1"; }
    put_file "$dest" 0440 root root <"$tmp"
    rm -f -- "$tmp"
}
install_sudoers "$SRC/deploy/sudoers-opnsense-manager" opnsense-manager

# In-app update (system_update.php) pulls the git checkout this was installed from and
# syncs it here. deploy/opnmgr-update-wrapper names the maintainer's checkout and
# account; the copy installed here names this host's.
if [ "$IS_GIT" = 1 ] && [ "$SAME_TREE" = 0 ]; then
    GIT_OWNER="$(stat -c %U "$SRC")"
    UPD="$(mktemp)"
    sed -e "s#^GIT_DIR=\"/home/administrator/opnsense\"#GIT_DIR=\"$SRC\"#" \
        -e "s#sudo -u administrator git#sudo -u $GIT_OWNER git#" \
        -e "s#sudo -u administrator /usr/bin/php#sudo -u $GIT_OWNER /usr/bin/php#" \
        -e "s#administrator:administrator#$OWNER:$OWNER#g" \
        -e "s#administrator:www-data#$OWNER:www-data#g" \
        "$SRC/deploy/opnmgr-update-wrapper" >"$UPD"
    if grep -qE '^GIT_DIR="/home/administrator/opnsense"' "$UPD" || ! grep -qF "GIT_DIR=\"$SRC\"" "$UPD" \
        || { [ "$OWNER" != administrator ] && grep -q 'administrator:' "$UPD"; }; then
        warn "deploy/opnmgr-update-wrapper changed shape; in-app update not installed"
    else
        copy_file "$UPD" "$(p /usr/local/sbin/opnmgr-update-wrapper)" 0755 root root
        printf '# OPNManager in-app update (system_update.php). Written by scripts/install.sh.\nwww-data ALL=(root) NOPASSWD: /usr/local/sbin/opnmgr-update-wrapper\n' >"$UPD"
        install_sudoers "$UPD" opnmgr-update
    fi
    rm -f -- "$UPD"
else
    note "in-app update not installed: it needs a git checkout separate from $TARGET (System Update will say so)"
fi

copy_file "$SRC/deploy/opnmanager.cron" "$(p /etc/cron.d/opnmanager)" 0644 root root

# PHP security remediation (3.141.0): root-owned, run by administrators and by the optional daily auto job; never by
# www-data (no sudo rule). Its policy file belongs to the administrator: written once, never overwritten.
copy_file "$SRC/deploy/opnmgr-php-remediate" "$(p /usr/local/sbin/opnmgr-php-remediate)" 0755 root root
copy_file "$SRC/deploy/opnmanager-php-security.cron" "$(p /etc/cron.d/opnmanager-php-security)" 0644 root root
if [ ! -f "$(p /etc/opnmgr/php-security.conf)" ]; then
    printf '%s\n' "# OPNManager PHP security remediation policy (read by /usr/local/sbin/opnmgr-php-remediate --auto)." \
        "# AUTO_REMEDIATE=yes applies PHP security updates automatically, only within MAINTENANCE_HOURS (local, from-to)." \
        "AUTO_REMEDIATE=no" "MAINTENANCE_HOURS=03-05" | put_file "$(p /etc/opnmgr/php-security.conf)" 0644 root root
else
    note "$(p /etc/opnmgr/php-security.conf) kept"
fi
if [ -z "$SB" ] && crontab -l -u www-data 2>/dev/null | grep -q '/var/www/opnsense/cron/'; then
    warn "www-data's own crontab also runs OPNManager jobs; remove them (crontab -e -u www-data) or each job runs twice"
fi

# =============================================================================
step "9/11 Web server and TLS"
# =============================================================================
SITE="$(p /etc/nginx/sites-available/opnmanager)"
SITE_LINK="$(p /etc/nginx/sites-enabled/opnmanager)"
LE_DIR="/etc/letsencrypt/live/$MGR_HOST"
SELF_DIR=/etc/ssl/opnmgr

# Which certificate: an explicit one, else what the managed site already uses, else
# Let's Encrypt (when issued), else a self-signed one made here.
if [ -z "$TLS_CERT" ] && [ -f "$SITE" ] && grep -qF "$MANAGED_MARK" "$SITE"; then
    TLS_CERT="$(sed -n 's/^[[:space:]]*ssl_certificate[[:space:]]\{1,\}\([^;]*\);.*/\1/p' "$SITE" | head -n 1)"
    TLS_KEY="$(sed -n 's/^[[:space:]]*ssl_certificate_key[[:space:]]\{1,\}\([^;]*\);.*/\1/p' "$SITE" | head -n 1)"
fi
if [ -z "$TLS_CERT" ] && [ -r "$(p "$LE_DIR/fullchain.pem")" ]; then
    TLS_CERT="$LE_DIR/fullchain.pem"; TLS_KEY="$LE_DIR/privkey.pem"
fi
if [ -z "$TLS_CERT" ]; then
    TLS_CERT="$SELF_DIR/opnmgr.crt"; TLS_KEY="$SELF_DIR/opnmgr.key"
fi
if [ "$TLS_CERT" = "$SELF_DIR/opnmgr.crt" ] && [ ! -f "$(p "$TLS_CERT")" ]; then
    note "creating a self-signed certificate for $MGR_HOST"
    ensure_dir "$(p "$SELF_DIR")" 0700 root root
    run openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
        -subj "/CN=$MGR_HOST" -addext "subjectAltName=DNS:$MGR_HOST" \
        -keyout "$(p "$TLS_KEY")" -out "$(p "$TLS_CERT")"
    run chmod 0600 "$(p "$TLS_KEY")"
    run chmod 0644 "$(p "$TLS_CERT")"
fi
note "certificate: $TLS_CERT"

# Snippets from deploy/, with this host's PHP-FPM socket (deploy/ names PHP 8.3's).
copy_file "$SRC/deploy/nginx-opnmgr-hardening.conf" "$(p /etc/nginx/snippets/opnmgr-hardening.conf)" 0644 root root
for s in agit8or-connect:opnmgr-connect opnmgr-api:opnmgr-api; do
    sed "s#unix:/var/run/php/php8\.3-fpm\.sock#unix:$FPM_SOCK#" "$SRC/deploy/nginx-${s%%:*}.conf" \
        | put_file "$(p "/etc/nginx/snippets/${s#*:}.conf")" 0644 root root
done

render_site() {
    cat <<EOF
$MANAGED_MARK
# Re-running the installer rewrites this file and keeps the previous copy as
# opnmanager.bak-<time>. Delete the line above to keep your own edits instead.
server {
    listen 80;
    listen [::]:80;
    server_name $MGR_HOST;
    location / {
        return 301 https://\$host\$request_uri;
    }
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name $MGR_HOST;
    root $TARGET;
    index index.php;
    client_max_body_size 10M;

    ssl_certificate $TLS_CERT;
    ssl_certificate_key $TLS_KEY;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:OPNMGR_SSL:10m;
    ssl_session_timeout 10m;

    include /etc/nginx/snippets/opnmgr-hardening.conf;
    # Agit8or Connect routes; they answer 404 until Connect is turned on.
    include /etc/nginx/snippets/opnmgr-connect.conf;
    # Public REST API clean URLs (docs/API.md).
    include /etc/nginx/snippets/opnmgr-api.conf;

    location /assets/ {
        expires 1y;
        add_header Cache-Control "public, immutable";
        try_files \$uri =404;
    }

    # Agent downloads: the installers, packages and the signed manifest only.
    location ^~ /downloads/plugins/ {
        expires 1h;
        add_header Cache-Control "public";
        try_files \$uri =404;
    }
    location ^~ /downloads/pfsense/ {
        expires 1h;
        add_header Cache-Control "public";
        try_files \$uri =404;
    }
    location = /downloads/manifest.json {
        add_header Cache-Control "no-cache";
        try_files \$uri =404;
    }
    location ^~ /downloads/ {
        return 404;
    }

    location / {
        try_files \$uri \$uri/ /index.php?\$query_string;
    }

    location ~ \.php\$ {
        include snippets/fastcgi-php.conf;
        fastcgi_param HTTPS on;
        fastcgi_param HTTP_X_FORWARDED_PROTO https;
        fastcgi_param SERVER_PORT 443;
        fastcgi_pass unix:$FPM_SOCK;
        fastcgi_read_timeout 600s;
    }
}
EOF
}

SITE_BACKUP=''
write_site() {
    local new
    new="$(render_site)"
    if [ -f "$SITE" ] && ! grep -qF "$MANAGED_MARK" "$SITE"; then
        warn "$SITE has local edits (no installer marker): left unchanged"
        return 0
    fi
    if [ -f "$SITE" ] && [ "$(cat "$SITE")" = "$new" ]; then
        note "nginx site is current"
    else
        if [ -f "$SITE" ]; then
            SITE_BACKUP="$SITE.bak-$(date +%Y%m%d%H%M%S)"
            run cp -p -- "$SITE" "$SITE_BACKUP"
        fi
        printf '%s\n' "$new" | put_file "$SITE" 0644 root root
    fi
    run mkdir -p -- "$(dirname -- "$SITE_LINK")"
    [ -L "$SITE_LINK" ] || run ln -sfn /etc/nginx/sites-available/opnmanager "$SITE_LINK"
}
check_nginx() {
    if ! run nginx -t; then
        if [ -n "$SITE_BACKUP" ]; then
            cp -p -- "$SITE_BACKUP" "$SITE"
            warn "restored the previous $SITE"
        fi
        die "nginx -t failed; see above"
    fi
}

write_site
run systemctl enable --now "php$PV-fpm"
# A PHP upgrade in step 2: the configuration must load before PHP-FPM is restarted onto the new code.
if [ "$PHPFPM_CHANGED" = 1 ]; then
    run "php-fpm$PV" -t || die "php-fpm$PV -t failed after the PHP upgrade; PHP-FPM was not restarted"
    run systemctl restart "php$PV-fpm"
fi
if [ "$DRY_RUN" = 0 ] && command -v "$PHP_BIN" >/dev/null 2>&1; then
    rc=0; phpsec_check --quiet || rc=$?
    [ "$rc" -ne 2 ] || die "PHP is still vulnerable after the restart; run: sudo opnmgr-php-remediate"
fi
run systemctl enable --now nginx
check_nginx
run systemctl reload nginx

if [ "$CERTBOT" = 1 ] && [ "$TLS_CERT" != "$LE_DIR/fullchain.pem" ]; then
    note "requesting a Let's Encrypt certificate for $MGR_HOST (as requested with --certbot)"
    run certbot certonly --nginx --non-interactive --agree-tos -m "$CERTBOT_EMAIL" -d "$MGR_HOST"
    TLS_CERT="$LE_DIR/fullchain.pem"; TLS_KEY="$LE_DIR/privkey.pem"
    write_site
    check_nginx
    run systemctl reload nginx
fi
run systemctl enable --now cron

# =============================================================================
step "10/11 First administrator"
# =============================================================================
ADMIN_PASSWORD_SHOWN=''
ADMINS=0
if [ "$DB_READY" = 1 ]; then
    ADMINS="$(sql_value "SELECT COUNT(*) FROM \`$DB_NAME\`.users WHERE role='admin';")"
fi
if [ "${ADMINS:-0}" -ge 1 ]; then
    note "an administrator exists: none created"
elif [ "$DRY_RUN" = 1 ]; then
    note "[dry-run] create administrator '$ADMIN_USER' with scripts/create_admin.php (password on stdin)"
else
    ADMIN_PASSWORD="${OPNMGR_ADMIN_PASSWORD:-}"
    if [ -z "$ADMIN_PASSWORD" ] && [ "$INTERACTIVE" = 1 ]; then
        printf 'Password for %s (at least 12 characters; empty = generate one): ' "$ADMIN_USER" >/dev/tty
        IFS= read -rs ADMIN_PASSWORD </dev/tty || ADMIN_PASSWORD=''
        printf '\n' >/dev/tty
    fi
    if [ -z "$ADMIN_PASSWORD" ]; then
        ADMIN_PASSWORD="$(random_secret)"
        ADMIN_PASSWORD_SHOWN="$ADMIN_PASSWORD"
    fi
    [ "${#ADMIN_PASSWORD}" -ge 12 ] || die "the administrator password must be at least 12 characters"
    case "$ADMIN_PASSWORD" in *$'\n'*|*$'\r'*) die "the administrator password cannot contain a line break" ;; esac
    # create_admin.php reads username, email, password and confirmation from stdin when
    # given no arguments, so the password never appears in a process list.
    printf '%s\n%s\n%s\n%s\n' "$ADMIN_USER" "$ADMIN_EMAIL" "$ADMIN_PASSWORD" "$ADMIN_PASSWORD" \
        | runuser -u "$OWNER" -- "$PHP_BIN" "$T/scripts/create_admin.php" 2>&1 | grep -v -i 'stty' || true
    ADMIN_PASSWORD=''
    [ "$(sql_value "SELECT COUNT(*) FROM \`$DB_NAME\`.users WHERE role='admin';")" -ge 1 ] \
        || die "the administrator was not created (see above); run: sudo -u $OWNER php $TARGET/scripts/create_admin.php"
fi

# =============================================================================
step "11/11 Agent package and signed manifest"
# =============================================================================
if [ "$AGENT_SOURCE" = skip ]; then
    note "skipped (--agent-source skip): run php scripts/stage_agent_package.php before enrolling a firewall"
elif [ "$DRY_RUN" = 0 ] && runuser -u "$OWNER" -- "$PHP_BIN" "$T/scripts/stage_agent_package.php" --status >/dev/null 2>&1; then
    note "an agent package is staged and verified"
else
    case "$AGENT_SOURCE" in
        local)    as_owner "$PHP_BIN" "$T/scripts/stage_agent_package.php" --build-local ;;
        release)  note "downloading this version's agent release from GitHub (as requested)"
                  as_owner "$PHP_BIN" "$T/scripts/stage_agent_package.php" ;;
        import:*) as_owner "$PHP_BIN" "$T/scripts/stage_agent_package.php" --import "${AGENT_SOURCE#import:}" ;;
    esac
fi
if [ "$DRY_RUN" = 1 ]; then
    note "[dry-run] sign_release.php --verify, and --publish if the manifest is missing or stale"
elif runuser -u "$OWNER" -- "$PHP_BIN" "$T/scripts/sign_release.php" --verify >/dev/null 2>&1; then
    note "downloads/manifest.json is signed and current"
else
    as_owner "$PHP_BIN" "$T/scripts/sign_release.php" --publish
fi

# =============================================================================
step "Done"
# =============================================================================
if [ "$DRY_RUN" = 1 ]; then
    say "Dry run complete: nothing was changed. Run again without --dry-run to install."
    exit 0
fi
say "OPNManager $VERSION is installed at $APP_URL"
if [ -n "$ADMIN_PASSWORD_SHOWN" ]; then
    say ""
    say "  Administrator: $ADMIN_USER"
    say "  Password:      $ADMIN_PASSWORD_SHOWN"
    say "  This password is shown once and stored nowhere else. Sign in and change it;"
    say "  two-factor enrolment is required for administrators."
fi
cat <<EOF

Next steps:
  1. Back up $TARGET/.env: OPNMGR_MASTER_KEY and OPNMGR_RELEASE_SIGNING_KEY cannot be
     recovered, and every stored firewall credential depends on the first.
EOF
if [ "$TLS_CERT" = "$SELF_DIR/opnmgr.crt" ]; then
    cat <<EOF
  2. The certificate is self-signed. Firewalls verify the manager's certificate, so
     enrolment fails until it is trusted: re-run with --certbot --certbot-email <you>
     (needs public DNS for $MGR_HOST and port 80 reachable), or with --tls-cert/--tls-key.
EOF
else
    say "  2. TLS uses $TLS_CERT."
fi
cat <<EOF
  3. Sign in at $APP_URL, enrol two-factor authentication, then configure SMTP and
     alerts under Settings.
  4. Add your first firewall: Add Firewall -> Create & Get Key (README.md, Quick Start step 3).
  5. To upgrade later: update the checkout and run this installer again.
EOF
