<?php
/**
 * Linked tickets shown beside OPNManager's own state (3.138.0): on an incident, and on a firewall's overview for its
 * open incidents. Read-only. A ticket's state is shown as ticket workflow, never as the incident's or the firewall's
 * health. Links open only https addresses recorded by the integration (for Agit8or Connect: the peer origin verified
 * at pairing plus the path the peer sent), never an absolute URL taken from an event.
 */

if (!function_exists('ticket_links_for')) {
    /**
     * @param 'incident'|'firewall' $by
     * @return list<array> link rows with destination name, incident title and status
     */
    function ticket_links_for(string $by, int $id, bool $openOnly = false): array
    {
        $col = $by === 'incident' ? 'l.incident_id' : 'l.firewall_id';
        $sql = "SELECT l.id, l.incident_id, l.external_id, l.external_url, l.ticket_state, l.link_state, l.external_assignee, l.last_inbound_at,
                       l.closed_while_incident_active, d.name AS destination_name, d.type AS destination_type, i.title AS incident_title, i.status AS incident_status
                  FROM integration_ticket_links l
                  JOIN integration_destinations d ON d.id = l.destination_id
             LEFT JOIN alert_incidents i ON i.id = l.incident_id
                 WHERE {$col} = ? AND l.link_state <> 'abandoned'" . ($openOnly ? " AND i.status IN ('open','acknowledged')" : '') . '
              ORDER BY l.id DESC LIMIT 50';
        try {
            $s = db()->prepare($sql);
            $s->execute([$id]);
            return $s->fetchAll(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            return [];
        }
    }

    function ticket_link_anchor(array $l): string
    {
        $h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
        $label = $l['external_id'] !== null && $l['external_id'] !== '' ? $l['external_id'] : 'ticket';
        $url = (string)($l['external_url'] ?? '');
        if (!preg_match('#^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/#', $url)) {
            return $h($label);
        }
        return '<a href="' . $h($url) . '" target="_blank" rel="noopener noreferrer">' . $h($label) . '</a>';
    }

    /** Table rows for the incident detail ("Linked tickets"). */
    function ticket_links_incident_html(int $incidentId): string
    {
        $h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
        $rows = ticket_links_for('incident', $incidentId);
        if (!$rows) {
            return '<span class="text-muted">None</span>';
        }
        $o = '<ul class="list-unstyled mb-0">';
        foreach ($rows as $l) {
            $o .= '<li>' . ticket_link_anchor($l) . ' <span class="text-muted small">in ' . $h($l['destination_name']) . '</span> '
                . '<span class="status-badge tone-' . ($l['ticket_state'] === 'closed' ? 'neutral' : 'info') . '">ticket ' . $h($l['ticket_state']) . '</span>'
                . ($l['external_assignee'] ? ' <span class="small">assigned to ' . $h($l['external_assignee']) . '</span>' : '')
                . ($l['last_inbound_at'] ? ' <span class="small text-muted">updated ' . $h($l['last_inbound_at']) . '</span>' : '')
                . '</li>';
        }
        return $o . '</ul><div class="small text-muted">Ticket state is workflow only: it never resolves this incident.</div>';
    }

    /** A card listing tickets linked to this firewall's open incidents; empty string when there are none. */
    function ticket_links_firewall_card_html(int $firewallId): string
    {
        $h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
        $rows = ticket_links_for('firewall', $firewallId, true);
        if (!$rows) {
            return '';
        }
        $o = '<section class="card" aria-labelledby="fd-tickets-h"><div class="card-header"><h2 class="section-title mb-0" id="fd-tickets-h">Linked tickets</h2></div>'
           . '<div class="card-body p-0"><table class="table table-sm mb-0"><thead><tr><th scope="col">Incident</th><th scope="col">Ticket</th><th scope="col">Ticket state</th></tr></thead><tbody>';
        foreach ($rows as $l) {
            $o .= '<tr><td><a href="/incidents.php?incident=' . (int)$l['incident_id'] . '">' . $h($l['incident_title'] ?? ('#' . $l['incident_id'])) . '</a></td>'
                . '<td>' . ticket_link_anchor($l) . ' <span class="small text-muted">' . $h($l['destination_name']) . '</span></td>'
                . '<td>' . $h($l['ticket_state']) . ($l['external_assignee'] ? ' <span class="small">(' . $h($l['external_assignee']) . ')</span>' : '') . '</td></tr>';
        }
        return $o . '</tbody></table></div></section>';
    }
}
