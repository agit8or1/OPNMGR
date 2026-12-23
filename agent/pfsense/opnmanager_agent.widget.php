<?php
/*
 * opnmanager_agent.widget.php - OPNManager agent status on the pfSense dashboard (agent 1.0.5).
 * Add it from the dashboard's "+" (Available Widgets). Read-only; the full page is Status > OPNManager Agent
 * (status_opnmanager_agent.php, the widget's title link).
 */

require_once("guiconfig.inc");
require_once("/usr/local/www/widgets/include/opnmanager_agent.inc");
require_once("/usr/local/opnmgr/opnmgr_status.inc");

$opnmgr_s = opnmgr_agent_status();
[$opnmgr_level, $opnmgr_text] = opnmgr_agent_health($opnmgr_s);
$opnmgr_icon = ['success' => 'fa-regular fa-circle-check', 'warning' => 'fa-solid fa-triangle-exclamation', 'danger' => 'fa-regular fa-circle-xmark'][$opnmgr_level];
$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
?>
<div class="content">
<table class="table table-striped table-hover table-condensed">
	<tbody>
		<tr>
			<th><?=gettext("Status")?></th>
			<td class="text-<?=$h($opnmgr_level)?>"><i class="<?=$h($opnmgr_icon)?>"></i> <?=$h($opnmgr_text)?></td>
		</tr>
		<tr>
			<th><?=gettext("Agent")?></th>
			<td><?=$h($opnmgr_s['version'] ?: 'unknown')?><?=$opnmgr_s['running'] ? ' (running)' : ' (stopped)'?></td>
		</tr>
		<tr>
			<th><?=gettext("Manager")?></th>
			<td><?=$h(parse_url($opnmgr_s['server'], PHP_URL_HOST) ?: 'not configured')?></td>
		</tr>
		<tr>
			<th><?=gettext("Last check-in")?></th>
			<td><?=$h(opnmgr_agent_when($opnmgr_s['last_success'], $opnmgr_s['now']))?></td>
		</tr>
<?php if ($opnmgr_s['consecutive_failures'] > 0 && $opnmgr_s['last_error_message'] !== ''): ?>
		<tr>
			<th><?=gettext("Last error")?></th>
			<td class="text-danger"><?=$h($opnmgr_s['last_error_message'])?></td>
		</tr>
<?php endif; ?>
	</tbody>
</table>
</div>
