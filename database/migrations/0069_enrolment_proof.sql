-- 0069_enrolment_proof (roadmap agent.enrollment)
--
-- Binds the first credential claim of an enrolled firewall to the enrolment token. Agent 1.9.5 creates a random
-- secret when it redeems a token and sends only its SHA-256 (enrolment_proof_sha256); the manager stores it on the
-- redeemed token. Until that firewall's agent has confirmed its API key, a check-in that does not present the key must
-- present the secret, so the API key and signing secret are issued only to the device that redeemed the token - not to
-- anyone who knows the (device-derived, non-secret) hardware id.
--   enrollment_tokens.claim_proof_sha256   NULL = redeemed by an agent that sends no proof (1.9.4 and older,
--                                           pfSense 1.0.x): no proof is required, exactly as before
-- Idempotent: safe to re-run.

ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS claim_proof_sha256 CHAR(64) NULL DEFAULT NULL;
