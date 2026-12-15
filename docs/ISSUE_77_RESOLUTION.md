# Issue #77 — draft resolution comment

_Draft for the maintainer to post on GitHub issue #77. Not posted._

---

Thank you for the detailed report. Your analysis was right, and there were two more problems
behind the "completed" status. This is fixed on branch `fix/agent-updater-77` with agent 1.9.7.
That agent is built but not yet published or rolled out.

### What was wrong

1. **Wrong install mechanism.** The official installer extracts the plugin archive and copies it
   into `/usr/local` without registering a FreeBSD package. The GUI update (`inc/agent_update.php`)
   installed the same archive with `pkg add -f`, checked it with `pkg query` and rolled back with
   `pkg create`/`pkg add`. So it could not work on any officially installed agent, and neither could
   its rollback.
2. **The failure was recorded as `completed`.** The agent reports every command that does not time
   out as `completed`, because its `sh -c … | head` pipeline loses the exit status. Nothing on the
   manager read the update's output. Also, an update command that never answered matched the
   "reboot / agent restart" patterns, so after 10 minutes the stuck-command sweep marked it
   `completed` as well.

### What changed

- **Format detection.** The update reads what is installed. A tar-installed agent (the official
  installer) is upgraded. An agent registered with `pkg` is refused with an explanation and left
  untouched: the manager publishes the archive, and overwriting a registered package's files would
  leave the package database wrong.
- **One install mechanism.** The GUI update now uses the same path as the automatic
  manifest-verified self-update (1.9.5+): the verified installer running on the verified package.
  For an upgrade, the installer hands the file work to the package's new `update_apply.sh`.
- **Verification before anything changes.** The package and installer are checked against the
  SHA-256 the manager pinned into the command. Then `manifest_verify.py` checks the signed
  manifest's Ed25519 signature, the version and both checksums. Agents 1.9.5 and later use their
  installed copy against their pinned key. Older agents have no verifier, so they use the copy in
  the checksum-verified package against the manager's public key carried in the command, and the
  output says so. Downgrades and reinstalls of the same version are refused.
- **Transactional install** (`update_apply.sh`): a lock (one update at a time) and a journal. The
  exact files being replaced are backed up with their bytes, modes and owners. New files are staged
  next to their destinations and renamed into place one at a time, `agent.sh` first. The installed
  bytes and version are checked. The agent restart is detached, as in the installer, so the agent
  can report the result first. The update is committed only when the pid file names a live agent
  that reports the new version. Otherwise the backup is restored and the previous agent restarted.
- **Interrupted updates.** If an update or a rollback is cut off (power loss, kill), the journal is
  picked up when the agent starts, by the watchdog, and before the next update. The update is then
  finished or rolled back.
- **Preserved.** The hardware id, API key and secret, pinned release key, enrolment proof, other
  agent state under `/var/db/opnmanager_agent`, the settings in `/conf/config.xml` and `rc.conf` are
  never touched.
- **Honest status.** The update ends with an `OPNMGR_AGENT_UPDATE:` marker:
  - `FAILED`, or no marker at all, is recorded as **failed**. That includes the exact output in
    your report.
  - A successful install is left open. It becomes **completed** only when the restarted agent
    reports at check-in that this update was committed.
  - A rollback, or no confirmation within 20 minutes, is recorded as **failed**, with the reason.
  - Agent updates are no longer settled by the reboot sweep or sent again.

### Tests

`tests/agent_update_tar_test.php` is in CI. It runs the generated update command, the real
installer and `update_apply.sh` with `sh` against a fake firewall root. `fetch`, `sha256`, `pkg`,
`service`, `sysrc`, `crontab` and `id` are stubbed to behave like FreeBSD. It covers:

- a tar-installed upgrade from 1.9.5+ and from an agent older than 1.9.5;
- the pkg-registered refusal;
- rollback to exact bytes and modes when the new agent does not start or reports the wrong version;
- an invalid signature, a checksum mismatch or corrupt package, a downgrade or reinstall;
- an install killed mid-swap and a rollback killed part-way, with recovery;
- concurrent updates;
- credentials preserved byte for byte;
- failed / completed recording through `agent_checkin.php`.

The same suite fails on the previous code.

### Not yet verified

None of this has run on an OPNsense device yet. FreeBSD `sh`, `daemon(8)` restart timing and the
25-second restart delay inside a live agent still need a lab firewall. Agents that roll back to a
version older than 1.9.7 cannot report a result, so their failed update is recorded by the
20-minute timeout.

Upgrading: deploy the manager change, stage and publish agent 1.9.7
(`php scripts/stage_agent_package.php`, `php scripts/sign_release.php --publish`), then use
**Update Agent**. The manager refuses a GUI update to a target older than 1.9.7, because older
packages do not contain `update_apply.sh`. Any agent update command that is still queued from
before the change runs the old `pkg add` script; cancel and re-queue it.
