-- 0052_two_person_approval (3.104.0)
--
-- Optional two-person approval for policy deployments (Settings > Change approval). When it applies, the person who
-- planned a deployment, or re-planned any of its targets, cannot also approve it; another user with the
-- template.approve capability must. The setting lives in settings (policy_two_person: off | high_impact | all; off
-- by default, so an installation with one administrator keeps working).
--
--   planned_by     every user who planned or re-planned this deployment (comma-separated usernames)
--   two_person     1 when the rule applied at approval time (kept as the record of why approval needed someone else)
--   impact_reason  why the deployment counts as high impact ('' when it does not)
--
-- Emergency blocking does not go through policy approval and is not affected.
--
-- Idempotent: safe to re-run.

ALTER TABLE policy_deployments
    ADD COLUMN IF NOT EXISTS planned_by VARCHAR(512) NOT NULL DEFAULT '' AFTER created_by,
    ADD COLUMN IF NOT EXISTS two_person TINYINT(1) NOT NULL DEFAULT 0 AFTER planned_by,
    ADD COLUMN IF NOT EXISTS impact_reason VARCHAR(255) NOT NULL DEFAULT '' AFTER two_person;
