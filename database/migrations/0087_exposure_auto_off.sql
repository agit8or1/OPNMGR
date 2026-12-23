-- 3.144.0 (roadmap seccenter.exposure_risk): automatic exposure assessment is off unless an administrator turns it on
-- (Security > Exposure; setting exposure_auto_assess = '1'). The job still runs every 6 hours and records that it
-- skipped; Assess now always works.
UPDATE scheduled_tasks
   SET description = 'Security Center: when automatic assessment is on (off by default, Security > Exposure), assesses every firewall''s internet exposure and risk score from its configuration and OPNManager''s records, and keeps the history. Assess now always works.'
 WHERE task_name = 'exposure_assess';
