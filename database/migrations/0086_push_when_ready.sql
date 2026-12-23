-- 3.143.0 (roadmap policy.deploy): "Push profile" / "Push when ready". An administrator asks for a planned deployment to be
-- pushed as soon as its fresh backup has arrived and its plan has no blocker; the policy reconciler does it, approving
-- and applying as that administrator with the same checks as the Push plan button. Cleared when it is done, refused or
-- expires; the outcome is kept for the firewall page.
ALTER TABLE policy_deployments
    ADD COLUMN IF NOT EXISTS push_when_ready_user_id INT NULL COMMENT 'administrator who asked for it; NULL = not requested',
    ADD COLUMN IF NOT EXISTS push_when_ready_at DATETIME NULL COMMENT 'when it was requested; it expires after 30 minutes',
    ADD COLUMN IF NOT EXISTS push_when_ready_result VARCHAR(255) NULL COMMENT 'outcome of the last request: pushed, or why it was not';
