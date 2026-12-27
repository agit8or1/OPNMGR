<?php
/**
 * Publishing a generated report to the customer portal (msp.tenant_logins, docs/CUSTOMER_PORTAL.md).
 *
 * A customer account sees a report only after staff with report.deliver (administrators, as for share links) publish
 * it. Only a report that belongs to one customer can be published; a fleet report never can. Withdrawing it hides it
 * again at once. Both are audited with the report's customer.
 */
require_once __DIR__ . '/actions.php';

if (!function_exists('report_portal_publish')) {
    /**
     * Publish ($publish = true) or withdraw a report from its customer's portal.
     *
     * @return array{ok:bool, message:string, data:array}
     */
    function report_portal_publish(int $reportId, bool $publish): array
    {
        if ($d = report_need('report.deliver')) {
            return $d;
        }
        $rep = report_fetch_for_user($reportId);   // out of scope answers like a missing report
        if (!$rep) {
            return report_deny('Report not found');
        }
        if ($rep['customer_id'] === null) {
            return report_deny('A fleet report belongs to no customer and cannot be shown in a customer portal.');
        }
        $sql = $publish ? 'UPDATE reports SET portal_published_at = COALESCE(portal_published_at, NOW()) WHERE id = ?'
                        : 'UPDATE reports SET portal_published_at = NULL WHERE id = ?';
        db()->prepare($sql)->execute([(int)$rep['id']]);
        report_audit($publish ? 'report.portal_publish' : 'report.portal_withdraw', [
            'object_type' => 'report',
            'object_id'   => $rep['id'],
            'customer_id' => (int)$rep['customer_id'],
            'message'     => $publish ? 'Report published to the customer portal' : 'Report withdrawn from the customer portal',
        ]);
        return report_okay($publish ? 'Published to the customer portal.' : 'Withdrawn from the customer portal.');
    }
}
