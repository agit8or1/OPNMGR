-- 0065_emergency_unblock_confirmation (seccenter.emergency_block)
--
-- Undoing an emergency block used to mark the block 'removed' at once, before any firewall had confirmed the removal.
-- A firewall whose removal could not be queued, or which reported a failure, was left 'failed' under a 'removed' block:
-- the page offered no retry, nothing retried, and the address could still be blocked there.
--
-- Now a block being undone is 'removing' until every firewall confirms (OPNMGR_EMERGENCY_REMOVE=ok) or was never sent
-- the block. A firewall whose removal failed is 'remove_failed'; emergency_reconcile() retries it with exponential
-- backoff (remove_attempts, next_retry_at, last_error) and raises the incident security.unblock_failed once the
-- retries are exhausted. A person can retry by hand at any time.
--
-- Idempotent: safe to re-run (MODIFY to the same definition, ADD COLUMN IF NOT EXISTS).

ALTER TABLE emergency_blocks
    MODIFY COLUMN status ENUM('active','removing','expired','removed') NOT NULL DEFAULT 'active';

ALTER TABLE emergency_block_targets
    MODIFY COLUMN status ENUM('queued','enforced','failed','not_ready','refused','removing','remove_failed','removed','expired') NOT NULL DEFAULT 'queued';

ALTER TABLE emergency_block_targets
    ADD COLUMN IF NOT EXISTS remove_attempts INT NOT NULL DEFAULT 0 COMMENT 'Removal commands sent for this firewall',
    ADD COLUMN IF NOT EXISTS next_retry_at DATETIME NULL COMMENT 'When emergency_reconcile retries a failed removal; NULL = no automatic retry',
    ADD COLUMN IF NOT EXISTS last_error VARCHAR(500) NULL COMMENT 'Why the last removal attempt failed',
    ADD COLUMN IF NOT EXISTS removed_at DATETIME NULL COMMENT 'When the firewall confirmed the removal';

ALTER TABLE emergency_block_targets
    ADD KEY IF NOT EXISTS idx_retry (status, next_retry_at);

-- Blocks recorded as 'removed' by the old code while a firewall's removal had failed (or was still pending): they may
-- still be enforced there. Put them back to 'removing' so the retry path picks them up.
UPDATE emergency_blocks b
   SET b.status = 'removing'
 WHERE b.status = 'removed'
   AND EXISTS (SELECT 1 FROM emergency_block_targets t WHERE t.block_id = b.id AND t.status IN ('failed', 'removing'));
UPDATE emergency_block_targets t JOIN emergency_blocks b ON b.id = t.block_id
   SET t.status = 'remove_failed', t.remove_attempts = GREATEST(t.remove_attempts, 1), t.next_retry_at = COALESCE(t.next_retry_at, NOW()),
       t.last_error = COALESCE(t.last_error, t.detail)
 WHERE b.status = 'removing' AND t.status = 'failed';
