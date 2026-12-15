#!/bin/sh
# OPNManager agent: transactional install of a verified agent package (agent 1.9.7).
#
#   update_apply.sh apply --tree DIR --version V [--update-id ID]
#   update_apply.sh recover      finish or roll back an interrupted update (agent start, watchdog, next update)
#   update_apply.sh finalize     internal: restart the agent, verify it, commit or roll back (runs detached)
#   update_apply.sh status       print the journal and the last result
#
# The official installer extracts the plugin archive and copies it into /usr/local; nothing is registered with pkg(8).
# The manager's GUI update used `pkg add` / `pkg query` on that archive, so it failed on every officially installed
# agent, and its rollback was package-based too (GitHub issue #77). This script is the one install mechanism for an
# upgrade of an installed agent. The installer calls it (so the automatic, manifest-verified self-update and the
# operator-triggered update share it) once the package has been verified; it never downloads or verifies anything
# itself, and it refuses to run on an agent registered as a FreeBSD package.
#
# apply:
#   1. one update at a time (lock directory with the holder's pid; a dead holder's lock is taken over);
#   2. finishes or rolls back an interrupted earlier update first (journal);
#   3. refuses a downgrade, a reinstall of the same version, a tree that is not that version, symlinks or odd names;
#   4. backs up the exact files it will replace (bytes, modes, owners: cp -p) and checks the copies;
#   5. stages every new file next to its destination, then renames each into place (atomic per file), agent.sh
#      first so that an interruption leaves an agent that runs this recovery when it starts;
#   6. checks the installed bytes and version, then hands the lock to a detached finaliser and prints
#      "OPNMGR_AGENT_UPDATE: STAGED ...". It does not restart the agent itself: when the update runs as a command the
#      agent dispatched, restarting kills the process that reports the result (the installer's reason for its own
#      delayed restart).
# finalize (detached, after OPNMGR_UPDATE_RESTART_DELAY seconds): restarts the agent and waits until the pid file
#   names a live process that wrote "<pid> <version>" to agent.running with the new version, and is still alive
#   OPNMGR_UPDATE_STABLE_SECS later. Then it commits; otherwise it restores the backup, restarts the previous agent
#   and records the rollback. The result goes to /var/db/opnmanager_agent/update_result, which agent 1.9.7+ reports at
#   every check-in, so the manager records the command as completed only after a verified start.
#
# Files it never touches: everything outside the package's own files, which includes the agent's identity and
# credentials (/usr/local/etc/opnmanager_hardware_id, opnmanager_api_key, opnmanager_api_secret), the pinned release
# key (/usr/local/etc/opnmanager_release_pubkey), the enrolment proof and other state under /var/db/opnmanager_agent,
# the agent's settings in /conf/config.xml and rc.conf.
#
# Paths are relative to OPNMGR_ROOT (empty on a firewall; a scratch directory in tests). Nothing in this file may
# contain the agent script's full path as one literal: the agent's rc.d stop runs `pkill -f` on it, and this script
# must survive the restart it performs.

set -u
umask 022
# Appended, not prepended: the agent already runs with the system PATH, and the test suite puts its stubs first.
PATH=${PATH:+$PATH:}/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
export PATH

ROOT="${OPNMGR_ROOT:-}"
PREFIX="$ROOT/usr/local"
SCRIPTS_REL="opnsense/scripts/OPNsense/OPNManagerAgent"
AGENT_REL="$SCRIPTS_REL/agent.sh"
STATE="$ROOT/var/db/opnmanager_agent"
UPD="$STATE/update"
TXN="$UPD/txn"
JOURNAL="$UPD/journal"
LOCK="$STATE/update.lock"
RESULT="$STATE/update_result"
RUNNING="$STATE/agent.running"
PIDFILE="$ROOT/var/run/opnmanager_agent.pid"
LOG="$ROOT/var/log/opnmanager_agent_update.log"
PKG_NAME="os-opnmanager-agent"
RESTART_DELAY="${OPNMGR_UPDATE_RESTART_DELAY:-25}"
START_TIMEOUT="${OPNMGR_UPDATE_START_TIMEOUT:-120}"
STABLE_SECS="${OPNMGR_UPDATE_STABLE_SECS:-10}"
SELF="$0"

say() { echo "$(date '+%Y-%m-%d %H:%M:%S') [update] $*"; }

# One sanitised token for the marker and the result file: no quotes, backslashes or newlines can reach the JSON the
# agent builds from it.
clean() { printf '%s' "$1" | tr -c 'A-Za-z0-9._:,/+= -' '_' | cut -c1-300; }

marker() {
    # marker STATE reason
    echo "OPNMGR_AGENT_UPDATE: $1 id=$(clean "${UPDATE_ID:-}") from=$(clean "${FROM:-}") to=$(clean "${TO:-}") format=$(clean "${FORMAT:-tar}") reason=$(clean "${2:-}")"
}

die() {
    # A refusal before anything was changed.
    say "REFUSED: $1" >&2
    marker FAILED "$1"
    exit 1
}

version_of() {
    grep '^AGENT_VERSION=' "$1" 2>/dev/null | head -1 | cut -d'"' -f2
}

is_version() { echo "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; }

# 0 if $1 is strictly newer than $2 (both x.y.z).
newer_than() {
    echo "$1 $2" | awk '{
        split($1, a, "."); split($2, b, ".");
        for (i = 1; i <= 3; i++) { if (a[i] + 0 > b[i] + 0) exit 0; if (a[i] + 0 < b[i] + 0) exit 1 }
        exit 1 }'
}

# --- journal -------------------------------------------------------------------------------------------------------

jget() { sed -n "s/^$1=//p" "$JOURNAL" 2>/dev/null | head -1; }

journal_write() {
    # journal_write PHASE: the whole journal is rewritten and renamed into place, so it is never half-written.
    mkdir -p "$UPD" && chmod 700 "$UPD" 2>/dev/null
    {
        echo "phase=$1"
        echo "id=$(clean "${UPDATE_ID:-}")"
        echo "from=${FROM:-}"
        echo "to=${TO:-}"
        echo "format=${FORMAT:-tar}"
        echo "started=${STARTED:-$(date +%s)}"
    } > "$JOURNAL.tmp" && mv -f "$JOURNAL.tmp" "$JOURNAL"
}

journal_load() {
    UPDATE_ID=$(jget id); FROM=$(jget from); TO=$(jget to); FORMAT=$(jget format); STARTED=$(jget started)
}

record_result() {
    # record_result committed|rolled_back|abandoned reason
    ( umask 077
      echo "result=$1 id=$(clean "${UPDATE_ID:-}") from=$(clean "${FROM:-}") to=$(clean "${TO:-}") at=$(date +%s) reason=$(clean "${2:-}")" \
          > "$RESULT.tmp" && mv -f "$RESULT.tmp" "$RESULT" )
}

# --- lock ------------------------------------------------------------------------------------------------------------

holder_alive() {
    [ -n "$1" ] || return 1
    kill -0 "$1" 2>/dev/null || return 1
    # A pid can be reused after a crash or reboot: only an update_apply.sh process counts as the holder.
    ps -p "$1" -o command= 2>/dev/null | grep -q 'update_apply'
}

lock_acquire() {
    mkdir -p "$STATE" 2>/dev/null && chmod 700 "$STATE" 2>/dev/null
    if mkdir "$LOCK" 2>/dev/null; then
        echo $$ > "$LOCK/pid"
        return 0
    fi
    _holder=$(cat "$LOCK/pid" 2>/dev/null)
    if holder_alive "$_holder"; then
        LOCK_HOLDER="$_holder"
        return 1
    fi
    # The holder died (killed, power loss): take the lock over. Its journal, if any, is recovered next.
    say "Taking over a stale update lock (holder ${_holder:-unknown} is gone)"
    rm -rf "$LOCK"
    mkdir "$LOCK" 2>/dev/null || { LOCK_HOLDER="unknown"; return 1; }
    echo $$ > "$LOCK/pid"
}

lock_release() {
    [ "$(cat "$LOCK/pid" 2>/dev/null)" = "$$" ] && rm -rf "$LOCK"
}

# --- file set --------------------------------------------------------------------------------------------------------

mode_for() {
    case "$1" in
        *.sh|*.py|etc/rc.d/*) echo 755 ;;
        *) echo 644 ;;
    esac
}

# The package files, relative to /usr/local, in swap order: agent.sh and the watchdog first, so that once anything
# has been swapped the agent that starts (and the watchdog cron) is one that runs recovery.
file_list() {
    ( cd "$1" && find opnsense etc -type f 2>/dev/null ) | LC_ALL=C sort | awk -v a="$AGENT_REL" -v w="$SCRIPTS_REL/watchdog.sh" '
        $0 == a { first = $0; next } $0 == w { second = $0; next } { rest[n++] = $0 }
        END { if (first != "") print first; if (second != "") print second; for (i = 0; i < n; i++) print rest[i] }'
}

check_tree() {
    _tree="$1"
    [ -d "$_tree/opnsense" ] && [ -d "$_tree/etc" ] || die "the package does not contain the plugin tree"
    _odd=$(cd "$_tree" && find opnsense etc ! -type f ! -type d 2>/dev/null | head -1)
    [ -z "$_odd" ] || die "the package contains a link or special file ($_odd)"
    _bad=$(file_list "$_tree" | grep -Ev '^[A-Za-z0-9._/+-]+$' | head -1)
    [ -z "$_bad" ] || die "the package contains an unexpected file name"
    file_list "$_tree" | grep -q '\.\.' && die "the package contains a path with '..'"
    for _req in "$AGENT_REL" "$SCRIPTS_REL/watchdog.sh" "$SCRIPTS_REL/update_apply.sh" etc/rc.d/opnmanager_agent \
                etc/inc/plugins.inc.d/opnmanageragent.inc; do
        [ -s "$_tree/$_req" ] || die "the package is missing $_req"
    done
}

# --- rollback --------------------------------------------------------------------------------------------------------

remove_temps() {
    [ -f "$TXN/files" ] || return 0
    while read -r _kind _rel; do
        [ -n "$_rel" ] || continue
        rm -f "$PREFIX/$_rel.opnmgr-new" "$PREFIX/$_rel.opnmgr-restore"
    done < "$TXN/files"
}

remove_created_dirs() {
    [ -f "$TXN/dirs" ] || return 0
    # Deepest first; only directories this update created, and only if empty.
    sort -r "$TXN/dirs" | while read -r _d; do
        [ -n "$_d" ] && rmdir "$PREFIX/$_d" 2>/dev/null
    done
    return 0
}

# Restore every file this update touched to exactly what it was. Idempotent, so an interrupted rollback is finished
# by running it again.
rollback_files() {
    _errors=0
    if [ -f "$TXN/files" ]; then
        while read -r _kind _rel; do
            [ -n "$_rel" ] || continue
            _dest="$PREFIX/$_rel"
            case "$_kind" in
                old)
                    if [ ! -f "$TXN/backup/$_rel" ]; then
                        say "ROLLBACK ERROR: no backup of $_rel"; _errors=$((_errors + 1)); continue
                    fi
                    # Always copied back, even when the bytes already match (not yet swapped, or restored by an
                    # interrupted rollback): cp -p also puts the old mode, owner and times back. Renamed into place.
                    if ! { cp -p "$TXN/backup/$_rel" "$_dest.opnmgr-restore" && mv -f "$_dest.opnmgr-restore" "$_dest"; }; then
                        say "ROLLBACK ERROR: could not restore $_rel"
                        _errors=$((_errors + 1))
                    fi
                    # Test hook: die in the middle of a rollback (tests/agent_update_tar_test.php).
                    if [ -n "${OPNMGR_TEST_DIE_IN_ROLLBACK_AFTER:-}" ] && [ "$_rel" = "$OPNMGR_TEST_DIE_IN_ROLLBACK_AFTER" ]; then
                        kill -9 $$
                    fi
                    ;;
                new)
                    rm -f "$_dest"
                    ;;
            esac
        done < "$TXN/files"
    fi
    remove_temps
    remove_created_dirs
    return "$_errors"
}

# --- agent restart and verification ----------------------------------------------------------------------------------

restart_agent() {
    rm -f "$RUNNING"
    service opnmanager_agent restart >/dev/null 2>&1 \
        || "$PREFIX/etc/rc.d/opnmanager_agent" restart >/dev/null 2>&1 \
        || say "the agent restart command failed"
}

# wait_agent VERSION: 0 once the pid file names a live process that announced VERSION in agent.running (agent 1.9.7+),
# and that process is still the agent STABLE_SECS later. With VERSION empty (an older agent after a rollback, which
# writes no agent.running) a live pid is enough.
wait_agent() {
    _want="$1"
    _waited=0
    while [ "$_waited" -lt "$START_TIMEOUT" ]; do
        _pid=$(cat "$PIDFILE" 2>/dev/null)
        if [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
            if [ -z "$_want" ]; then
                return 0
            fi
            _rpid=""; _rver=""
            [ -f "$RUNNING" ] && read -r _rpid _rver < "$RUNNING"
            if [ "$_rpid" = "$_pid" ] && [ "$_rver" = "$_want" ]; then
                sleep "$STABLE_SECS"
                if [ "$(cat "$PIDFILE" 2>/dev/null)" = "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
                    return 0
                fi
                WAIT_REASON="the agent started as $_want but did not stay up"
                return 1
            fi
        fi
        sleep 1
        _waited=$((_waited + 1))
    done
    _pid=$(cat "$PIDFILE" 2>/dev/null)
    if [ -z "$_pid" ] || ! kill -0 "$_pid" 2>/dev/null; then
        WAIT_REASON="the agent did not start within ${START_TIMEOUT}s"
    else
        WAIT_REASON="the running agent did not report version $_want (it reports: $(cat "$RUNNING" 2>/dev/null))"
    fi
    return 1
}

cleanup_txn() {
    rm -f "$JOURNAL"
    rm -rf "$UPD/previous"
    # The exact previous files stay available for a manual rollback until the next update.
    if [ -d "$TXN/backup" ]; then
        mkdir -p "$UPD/previous" && mv "$TXN/backup" "$UPD/previous/backup" && cp "$TXN/files" "$UPD/previous/files" 2>/dev/null
    fi
    rm -rf "$TXN"
}

do_rollback() {
    # do_rollback REASON [restart]: restore and record; with "restart" (finalize, recover) also restart the previous
    # agent and wait for it. apply's own failures happen before any restart: the agent that is running still runs the
    # previous code (a renamed-over script keeps its old file open), and restarting it would kill the process that
    # reports this command's result.
    _reason="$1"
    _restart="${2:-}"
    say "Rolling back the update to $TO: $_reason"
    journal_write rolling_back
    if rollback_files; then
        say "Previous agent files restored (exact bytes and modes)"
    else
        _reason="$_reason; rollback incomplete, see $LOG"
    fi
    journal_write rolled_back
    if [ "$_restart" = "restart" ]; then
        service configd restart >/dev/null 2>&1 || true
        restart_agent
        if wait_agent ""; then
            say "Previous agent $FROM is running again"
        else
            say "WARNING: the previous agent did not come back (${WAIT_REASON:-}); the watchdog will retry"
            _reason="$_reason; previous agent not confirmed running"
        fi
    fi
    record_result rolled_back "$_reason"
    marker ROLLED_BACK "$_reason"
    rm -f "$JOURNAL"
    rm -rf "$TXN"
}

# --- commands --------------------------------------------------------------------------------------------------------

cmd_apply() {
    TREE=""; TO=""; UPDATE_ID=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --tree) TREE="${2:-}"; shift 2 ;;
            --version) TO="${2:-}"; shift 2 ;;
            --update-id) UPDATE_ID="${2:-}"; shift 2 ;;
            *) die "unknown option $1" ;;
        esac
    done
    FORMAT=tar
    FROM=$(version_of "$PREFIX/$AGENT_REL")
    is_version "$TO" || die "target version '$TO' is not a version"
    [ -d "$TREE" ] || die "package tree $TREE not found"
    [ -f "$PREFIX/$AGENT_REL" ] || die "no installed agent found; use the installer for a first install"
    is_version "$FROM" || die "cannot read the installed agent version"

    # The official installer never registers a package. An agent that is registered (built through the OPNsense
    # plugins framework) belongs to pkg(8): overwriting its files would leave the package database describing files
    # that are no longer there, so it is refused rather than half-updated.
    if command -v pkg >/dev/null 2>&1 && pkg info -e "$PKG_NAME" >/dev/null 2>&1; then
        FORMAT=pkg
        die "this agent is registered with pkg as $PKG_NAME $(pkg query %v "$PKG_NAME" 2>/dev/null); update it with pkg (System > Firmware > Plugins), not with the manager's archive"
    fi

    if ! lock_acquire; then
        die "another agent update is in progress (pid ${LOCK_HOLDER:-unknown})"
    fi
    # From here on every exit releases the lock unless it was handed to the finaliser.
    trap 'lock_release' EXIT

    if [ -f "$JOURNAL" ]; then
        say "An earlier update was interrupted; recovering it first"
        _want="$TO"; _id="$UPDATE_ID"
        recover_locked
        TO="$_want"; UPDATE_ID="$_id"; FORMAT=tar
        FROM=$(version_of "$PREFIX/$AGENT_REL")
    fi

    newer_than "$TO" "$FROM" || die "agent $TO is not newer than the installed $FROM (downgrade or reinstall refused)"
    check_tree "$TREE"
    [ "$(version_of "$TREE/$AGENT_REL")" = "$TO" ] || die "the package contains agent '$(version_of "$TREE/$AGENT_REL")', not $TO"

    STARTED=$(date +%s)
    say "Updating agent $FROM -> $TO (tar install, update id ${UPDATE_ID:-none})"
    rm -rf "$TXN"
    mkdir -p "$TXN/backup" && chmod 700 "$UPD" "$TXN" || die "cannot create $TXN"
    journal_write prepare
    # The copy that recovery runs: it must exist before anything is changed.
    cp "$SELF" "$TXN/update_apply.sh" || { rm -rf "$TXN"; rm -f "$JOURNAL"; die "cannot copy the updater into $TXN"; }
    chmod 700 "$TXN/update_apply.sh"
    : > "$TXN/files"; : > "$TXN/dirs"

    # 1. back up exactly what will be replaced
    file_list "$TREE" > "$TXN/list"
    while read -r rel; do
        dest="$PREFIX/$rel"
        if [ -e "$dest" ]; then
            mkdir -p "$TXN/backup/$(dirname "$rel")" \
                && cp -p "$dest" "$TXN/backup/$rel" \
                && cmp -s "$dest" "$TXN/backup/$rel" \
                || { rollback_files; rm -rf "$TXN"; rm -f "$JOURNAL"; die "could not back up $rel"; }
            echo "old $rel" >> "$TXN/files"
        else
            echo "new $rel" >> "$TXN/files"
        fi
    done < "$TXN/list"
    journal_write backed_up

    # 2. stage every file next to its destination (same file system, so the rename below is atomic)
    while read -r rel; do
        dest="$PREFIX/$rel"
        dir=$(dirname "$dest")
        if [ ! -d "$dir" ]; then
            # Record each directory level this update creates, so a rollback can remove them.
            _d=$(dirname "$rel")
            while [ "$_d" != "." ] && [ ! -d "$PREFIX/$_d" ]; do
                echo "$_d" >> "$TXN/dirs"
                _d=$(dirname "$_d")
            done
            mkdir -p "$dir" && chmod 755 "$dir"
        fi
        _staged=0
        if [ -e "$dest" ]; then
            # Keeps the current owner and group; the contents and mode are then the new ones.
            cp -p "$dest" "$dest.opnmgr-new" && cat "$TREE/$rel" > "$dest.opnmgr-new" && _staged=1
        else
            cp "$TREE/$rel" "$dest.opnmgr-new" && _staged=1
        fi
        if [ "$_staged" -ne 1 ] || ! chmod "$(mode_for "$rel")" "$dest.opnmgr-new" || ! cmp -s "$TREE/$rel" "$dest.opnmgr-new"; then
            rollback_files; rm -rf "$TXN"; rm -f "$JOURNAL"
            die "could not stage $rel (disk full?)"
        fi
    done < "$TXN/list"
    journal_write staged

    # 3. swap, one rename per file
    journal_write swapping
    while read -r rel; do
        if ! mv -f "$PREFIX/$rel.opnmgr-new" "$PREFIX/$rel"; then
            FAIL_REL="$rel"
            break
        fi
        # Test hook: stop dead in the middle of the swap, as a power cut or kill -9 would.
        if [ -n "${OPNMGR_TEST_DIE_AFTER:-}" ] && [ "$rel" = "$OPNMGR_TEST_DIE_AFTER" ]; then
            kill -9 $$
        fi
    done < "$TXN/list"
    if [ -n "${FAIL_REL:-}" ]; then
        do_rollback "could not install $FAIL_REL" >&2
        marker FAILED "could not install $FAIL_REL; previous agent restored"
        exit 1
    fi
    journal_write installed

    # 4. what is on disk is exactly the package
    while read -r rel; do
        if ! cmp -s "$TREE/$rel" "$PREFIX/$rel"; then
            do_rollback "installed $rel differs from the package" >&2
            marker FAILED "installed files did not verify; previous agent restored"
            exit 1
        fi
    done < "$TXN/list"
    if [ "$(version_of "$PREFIX/$AGENT_REL")" != "$TO" ]; then
        do_rollback "the installed agent does not report $TO" >&2
        marker FAILED "installed version did not verify; previous agent restored"
        exit 1
    fi
    say "Installed and verified on disk; restart and start-up check in ${RESTART_DELAY}s (detached)"

    # 5. hand the lock to the detached finaliser. Its stdout is the log, not this command's output pipe, or the
    #    agent would wait for it before reporting this result.
    nohup sh "$TXN/update_apply.sh" finalize < /dev/null >> "$LOG" 2>&1 &
    echo $! > "$LOCK/pid"
    trap - EXIT
    marker STAGED "installed; the agent restarts in ${RESTART_DELAY}s and the update is committed only if it starts as $TO"
    exit 0
}

cmd_finalize() {
    # Wait until apply has handed the lock over.
    _i=0
    while [ "$(cat "$LOCK/pid" 2>/dev/null)" != "$$" ]; do
        _i=$((_i + 1))
        [ "$_i" -gt 20 ] && { say "finalize: the update lock was not handed over; leaving it to recovery"; exit 1; }
        sleep 1
    done
    trap 'lock_release' EXIT
    journal_load
    [ "$(jget phase)" = "installed" ] || { say "finalize: journal phase is $(jget phase), not installed"; recover_locked; exit 0; }
    sleep "$RESTART_DELAY"
    journal_write verifying
    say "Restarting the agent to start $TO"
    restart_agent
    if wait_agent "$TO"; then
        journal_write committed
        record_result committed "agent $TO started and stayed up"
        say "Agent update $FROM -> $TO committed (pid $(cat "$PIDFILE" 2>/dev/null))"
        marker COMMITTED "agent $TO started"
        cleanup_txn
    else
        do_rollback "${WAIT_REASON:-the new agent did not start}" restart
    fi
    exit 0
}

# Recovery with the lock held.
recover_locked() {
    [ -f "$JOURNAL" ] || return 0
    journal_load
    _phase=$(jget phase)
    case "$_phase" in
        prepare|backed_up|staged)
            # Nothing was replaced yet.
            say "Recovery: update to $TO was interrupted while $_phase; nothing had been replaced"
            remove_temps
            remove_created_dirs
            record_result abandoned "interrupted while $_phase; nothing changed"
            rm -f "$JOURNAL"; rm -rf "$TXN"
            ;;
        swapping|installed|verifying|rolling_back|rolled_back)
            do_rollback "interrupted while $_phase" restart
            ;;
        committed)
            cleanup_txn
            ;;
        *)
            say "Recovery: unknown journal phase '$_phase'; rolling back"
            do_rollback "unknown journal phase" restart
            ;;
    esac
}

cmd_recover() {
    [ -f "$JOURNAL" ] || exit 0
    if ! lock_acquire; then
        say "Recovery: an update is in progress (pid ${LOCK_HOLDER:-unknown}); nothing to do"
        exit 0
    fi
    trap 'lock_release' EXIT
    recover_locked
    exit 0
}

cmd_status() {
    echo "journal:"; cat "$JOURNAL" 2>/dev/null || echo "  (none)"
    echo "lock: $(cat "$LOCK/pid" 2>/dev/null || echo none)"
    echo "last result: $(cat "$RESULT" 2>/dev/null || echo none)"
}

main() {
    _cmd="${1:-}"
    [ $# -gt 0 ] && shift
    case "$_cmd" in
        apply) cmd_apply "$@" ;;
        finalize) cmd_finalize ;;
        recover) cmd_recover ;;
        status) cmd_status ;;
        *) echo "usage: update_apply.sh apply --tree DIR --version V [--update-id ID] | recover | status" >&2; exit 2 ;;
    esac
}

# main runs and the script exits on one line: an update replaces this file while it runs (see self_update.sh).
main "$@"; exit $?
