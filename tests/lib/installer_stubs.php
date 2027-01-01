<?php
/**
 * Recording stand-ins for the host programs scripts/install.sh calls, shared by tests/installer_test.php (simulated
 * host, no database) and tests/installer_db_test.php (the same host with a real database). Each entry is the body of
 * a bash script; the suites prepend a line that appends "<name> <args>" to $STUB_LOG. State lives in $STUB_STATE.
 *
 * @return array<string,string> program name => bash body
 */
return [
    // Every stand-in appends "<name> <args>" to the call log: argv is what a process list shows.
    'apt-get'    => '[ -e "$STUB_STATE/apt_fails" ] && exit 100
seen=0; up=0; for a in "$@"; do if [ "$a" = install ]; then seen=1; elif [ "$a" = --only-upgrade ]; then up=1; elif [ "$seen" = 1 ]; then case "$a" in -*|Dpkg::*) ;; *) touch "$STUB_STATE/pkg_$a"; case "$a" in php*-cli) touch "$STUB_STATE/pkg_${a%-cli}-common" ;; esac ;; esac; fi; done
[ "$up" = 1 ] && [ -e "$STUB_STATE/php_candidate" ] && ! [ -e "$STUB_STATE/upgrade_noop" ] && cp "$STUB_STATE/php_candidate" "$STUB_STATE/php_rev"; exit 0',
    // dpkg-query -W [-f FORMAT] PATTERN...: installed packages are the pkg_* files; PHP packages carry the revision in
    // php_rev (a patched Ubuntu revision unless a test says otherwise); held_<pkg> marks a hold.
    'dpkg-query' => 'fmt=\'${Package}\t${Version}\n\'; pats=()
while [ $# -gt 0 ]; do case "$1" in -W) ;; -f) fmt=$2; shift ;; -f=*) fmt=${1#-f=} ;; -f*) fmt=${1#-f} ;; *) pats+=("$1") ;; esac; shift; done
rev=$(cat "$STUB_STATE/php_rev" 2>/dev/null || echo 8.3.6-0ubuntu0.24.04.15)
for f in "$STUB_STATE"/pkg_*; do [ -e "$f" ] || continue; n=${f##*/pkg_}
  for p in "${pats[@]}"; do case "$n" in $p)
    v=1.0; case "$n" in php*) v=$rev ;; esac; st="ii "; [ -e "$STUB_STATE/held_$n" ] && st="hi "
    o=${fmt//\$\{Package\}/$n}; o=${o//\$\{Version\}/$v}; o=${o//\$\{db:Status-Abbrev\}/$st}; o=${o//\$\{Status\}/install ok installed}
    printf "$o"; break ;; esac; done; done; exit 0',
    // apt-cache policy: every PHP package at php_rev, candidate php_candidate (or the same), both from Ubuntu security.
    'apt-cache'  => 'shift; rev=$(cat "$STUB_STATE/php_rev" 2>/dev/null || echo 8.3.6-0ubuntu0.24.04.15); cand=$(cat "$STUB_STATE/php_candidate" 2>/dev/null || echo "$rev")
if [ $# -eq 0 ]; then printf " 500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64\n"; exit 0; fi
for n in "$@"; do printf "%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n" "$n" "$rev" "$cand"
  [ "$cand" != "$rev" ] && printf "     %s 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n" "$cand"
  printf " *** %s 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n        100 /var/lib/dpkg/status\n" "$rev"; done',
    'php-fpm8.3' => '[ -e "$STUB_STATE/fpm_config_broken" ] && exit 78; exit 0',
    'systemctl'  => 'exit 0',
    'nginx'      => 'exit 0',
    'certbot'    => 'exit 0',
    'composer'   => 'exit 0',
    'chown'      => 'exit 0',
    'useradd'    => 'touch "$STUB_STATE/user_${*: -1}"',
    'getent'     => '[ "$2" = www-data ] && { echo "www-data:x:33:33::/var/www:/usr/sbin/nologin"; exit 0; }; [ -e "$STUB_STATE/user_$2" ] && { echo "$2:x:999:999::/nonexistent:/usr/sbin/nologin"; exit 0; }; exit 2',
    'runuser'    => 'while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done; shift; exec "$@"',
    'visudo'     => 'if [ -x /usr/sbin/visudo ]; then exec /usr/sbin/visudo "$@"; fi; exit 0',
    'mysql'      => 'sql=$(cat); { printf "%s\n" "-- mysql $*"; printf "%s\n" "$sql"; } >> "$STUB_STATE/mysql.stdin"
case "$sql" in *"DROP DATABASE"*) touch "$STUB_STATE/dropped" ;; esac
case "$sql" in *"CREATE DATABASE IF NOT EXISTS"*) touch "$STUB_STATE/schema"; touch "$STUB_STATE/schema_loads/$(date +%s%N)" ;; esac
case "$sql" in
  "SELECT 1;") echo 1 ;;
  *information_schema.TABLES*) [ -e "$STUB_STATE/schema" ] && echo 1 || echo 0 ;;
  *"users WHERE role="*) [ -e "$STUB_STATE/admin" ] && echo 1 || echo 0 ;;
esac
exit 0',
    'php'        => 'case "$*" in
  *scripts/migrate.php*) echo "Database is up to date."; exit 0 ;;
  *scripts/create_admin.php*) cat > "$STUB_STATE/create_admin.stdin"; touch "$STUB_STATE/admin"; echo "Created administrator"; exit 0 ;;
esac
exec "$REAL_PHP" "$@"',
];
