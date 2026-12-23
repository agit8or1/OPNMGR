<?php
/*
 * status_opnmanager_agent.php - Status > OPNManager Agent (agent 1.0.5): whether the OPNManager agent runs, which
 * manager it reports to, its last check-ins and its log. Read-only: it changes nothing, config.xml included.
 * Reached from the OPNManager Agent dashboard widget's title, or https://<firewall>/status_opnmanager_agent.php.
 */
##|+PRIV
##|*IDENT=page-status-opnmanager-agent
##|*NAME=Status: OPNManager Agent
##|*DESCR=Allow access to the 'Status: OPNManager Agent' page.
##|*MATCH=status_opnmanager_agent.php*
##|-PRIV

require_once("guiconfig.inc");
require_once("/usr/local/opnmgr/opnmgr_status.php");

$s = opnmgr_agent_status(60);
[$level, $text] = opnmgr_agent_health($s);
$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');

$pgtitle = array(gettext("Status"), gettext("OPNManager Agent"));
include("head.inc");
?>
<div class="alert alert-<?=$h($level)?>" role="alert"><strong><?=$h($text)?></strong></div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext("Agent")?></h2></div>
	<div class="panel-body">
		<dl class="dl-horizontal">
			<dt><?=gettext("Version")?></dt><dd><?=$h($s['version'] ?: 'unknown')?></dd>
			<dt><?=gettext("Service")?></dt><dd><?=$s['running'] ? $h('running' . ($s['pid'] ? ' (pid ' . $s['pid'] . ')' : '')) : '<span class="text-danger">stopped</span>'?></dd>
			<dt><?=gettext("Manager")?></dt><dd><?=$h($s['server'] ?: 'not configured')?><?=$s['server'] !== '' && !$s['verify_ssl'] ? ' <span class="text-warning">(certificate not verified)</span>' : ''?></dd>
			<dt><?=gettext("Enrolled")?></dt><dd><?=$s['enrolled'] ? 'yes' : ($s['enroll_pending'] ? 'waiting (enrolment key configured)' : 'no')?></dd>
			<dt><?=gettext("Hardware ID")?></dt><dd><code><?=$h($s['hardware_id'] ?: 'none')?></code></dd>
			<dt><?=gettext("Check-in interval")?></dt><dd><?=$h($s['interval'])?> s</dd>
			<dt><?=gettext("Last check-in")?></dt><dd><?=$h(opnmgr_agent_when($s['last_success'], $s['now']))?></dd>
			<dt><?=gettext("Last attempt")?></dt><dd><?=$h(opnmgr_agent_when($s['last_attempt'], $s['now']))?></dd>
			<dt><?=gettext("Last failure")?></dt><dd><?=$h(opnmgr_agent_when($s['last_error'], $s['now']))?><?=$s['last_error_message'] !== '' ? '<br><code>' . $h($s['last_error_message']) . '</code>' : ''?></dd>
		</dl>
<?php if (!$s['last_attempt']): ?>
		<p class="text-muted"><?=gettext("Check-in results are recorded by agent 1.0.5 and later; they appear after its first check-in.")?></p>
<?php endif; ?>
	</div>
</div>

<div class="panel panel-default">
	<div class="panel-heading"><h2 class="panel-title"><?=gettext("Agent log")?> <small>/var/log/opnmgr_agent.log, <?=gettext("last 60 lines")?></small></h2></div>
	<div class="panel-body">
		<pre style="max-height: 30em; overflow: auto;"><?=$s['log'] ? $h(implode("\n", $s['log'])) : gettext("The log is empty.")?></pre>
	</div>
</div>

<div class="infoblock">
	<?=print_info_box(gettext("The agent is managed from OPNManager. From the shell: /usr/local/etc/rc.d/opnmgr_agent.sh status (or restart). This page only reads the agent's files."), 'info', false)?>
</div>
<?php include("foot.inc"); ?>
