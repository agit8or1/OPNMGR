-- 0057_deployment_schedule (3.112.0)
--
-- Scheduled policy deployments (roadmap seccenter.profiles: "deployment scheduling"). An approved deployment can be
-- given a start time - a maintenance window - instead of being applied at once. Fifteen minutes before, the reconciler
-- requests a fresh configuration backup of each target; at the time it starts the deployment through
-- policy_deployment_execute(), so every check of an immediate apply still runs then (fresh base, approval bound to the
-- plan and configuration fingerprint, lab gate, agent version).
-- Idempotent: safe to re-run.

ALTER TABLE policy_deployments ADD COLUMN IF NOT EXISTS scheduled_for DATETIME NULL DEFAULT NULL;
ALTER TABLE policy_deployments ADD COLUMN IF NOT EXISTS scheduled_by VARCHAR(64) NULL DEFAULT NULL;
ALTER TABLE policy_deployments ADD COLUMN IF NOT EXISTS schedule_backup_requested_at DATETIME NULL DEFAULT NULL;
