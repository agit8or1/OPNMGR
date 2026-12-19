-- 0083_policy_remove_deployments (3.134.0)
--
-- A deployment either applies a template revision (mode 'apply', the only mode before 3.134.0) or removes the
-- template's managed objects from the target firewalls (mode 'remove': the plan treats the template as empty, so every
-- object carrying its marker is deleted). Removal goes through the same plan, approval, backup, apply, read-back and
-- automatic rollback as any change. Used by "Remove from this firewall" for security profiles.
-- Idempotent: safe to re-run.

ALTER TABLE policy_deployments
    ADD COLUMN IF NOT EXISTS mode ENUM('apply', 'remove') NOT NULL DEFAULT 'apply'
        COMMENT 'apply a revision, or remove the template''s managed objects';
