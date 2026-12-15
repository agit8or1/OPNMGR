# os-opnmanager-agent

OPNManager Agent plugin for OPNsense - enables centralized firewall management.

## Description

This plugin connects OPNsense firewalls to an OPNManager server for centralized
management. It provides:

- **Status Monitoring**: Automatic check-ins reporting firewall health, version,
  and network information
- **Remote Updates**: Trigger OPNsense updates from the central management console
- **Command Execution**: Run administrative commands remotely
- **SSH Key Management**: Automatic deployment of SSH authorized keys for secure
  remote access
- **Update Detection**: Reports available OPNsense updates to the management server

## Installation

### From OPNsense Plugins (when available)

1. Go to **System > Firmware > Plugins**
2. Search for "opnmanager"
3. Click **Install**

### Manual Installation

```sh
fetch -o - https://your-opnmanager-server/plugins/install.sh | sh
```

The manual (official) installer extracts the plugin archive and copies its files into
`/usr/local`; it does not register a FreeBSD package, so `pkg info os-opnmanager-agent`
reports nothing on such a firewall. That is expected.

### Updating

Upgrades - automatic (rollout), or **Update Agent** in OPNManager - go through
`update_apply.sh` (agent 1.9.7+), called by the verified installer:

- the package and installer are checked against the signed release manifest
  (`manifest_verify.py`) and the checksums the manager pinned; downgrades and reinstalls of the
  same version are refused;
- the exact files being replaced are backed up to `/var/db/opnmanager_agent/update/`, each new
  file is staged next to its destination and renamed into place, `agent.sh` first;
- the agent is restarted detached (about 25 seconds later) and the update is committed only
  when the pid file names a running agent that reports the new version
  (`/var/db/opnmanager_agent/agent.running`); otherwise the previous files are restored and
  the previous agent restarted. The result is in `/var/db/opnmanager_agent/update_result` and
  is reported to the manager, which records the update as completed only then;
- an update interrupted part-way (power loss, kill) is finished or rolled back by
  `update_apply.sh recover`, which the agent runs when it starts, the watchdog runs every five
  minutes, and the next update runs first. One update runs at a time.

The agent's identity and credentials (`/usr/local/etc/opnmanager_hardware_id`,
`opnmanager_api_key`, `opnmanager_api_secret`), the pinned release key
(`opnmanager_release_pubkey`), the enrolment proof and other state in `/var/db/opnmanager_agent`,
and its settings in `/conf/config.xml` are never touched by an update. A transcript of every
update is in `/var/log/opnmanager_agent_update.log`; `sh
/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/update_apply.sh status` shows the journal,
lock and last result.

An agent registered with `pkg` (built through the OPNsense plugins framework) is not updated
by the manager: the manager publishes the archive, and overwriting a registered package's files
would leave the package database wrong. Update it with **System > Firmware > Plugins**.

## Configuration

1. Navigate to **Services > OPNManager Agent**
2. Configure the following settings:
   - **Enable Agent**: Enable/disable the agent service
   - **Server URL**: Your OPNManager server URL (e.g., `https://opnmanager.example.com`)
   - **Firewall ID**: The ID assigned to this firewall in OPNManager
   - **Check-in Interval**: How often to report status (60-3600 seconds)
   - **Allow SSH Key Management**: Let OPNManager deploy SSH keys
   - **Verify SSL Certificate**: Validate server certificate (recommended)
3. Click **Save**
4. Click **Start** to start the agent

## CLI Commands

```sh
# Check service status
configctl opnmanager_agent status

# Start the agent
configctl opnmanager_agent start

# Stop the agent
configctl opnmanager_agent stop

# Restart the agent
configctl opnmanager_agent restart

# Force immediate check-in
configctl opnmanager_agent checkin
```

## Log File

Agent logs are written to `/var/log/opnmanager_agent.log`

## Requirements

- OPNsense 24.1 or later
- Network connectivity to OPNManager server
- Valid Firewall ID from OPNManager

## Security Considerations

- All communication uses HTTPS
- SSL certificate verification is enabled by default
- SSH key management can be disabled if not needed
- The agent runs with minimal required privileges

## Troubleshooting

### Agent not starting

1. Check the log file: `cat /var/log/opnmanager_agent.log`
2. Verify Server URL and Firewall ID are configured
3. Test connectivity: `curl -v https://your-server/agent_checkin.php`

### Check-in failing

1. Verify network connectivity to the server
2. Check if SSL certificate is valid (or disable verification for testing)
3. Confirm Firewall ID is correct in OPNManager

## License

BSD 2-Clause License - see LICENSE file

## Contributing

Contributions are welcome! Please submit pull requests to the OPNsense plugins
repository: https://github.com/opnsense/plugins
