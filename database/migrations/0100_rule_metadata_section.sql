-- 0100_rule_metadata_section (docs/RULE_LIFECYCLE.md)
--
-- An OPNsense upgrade can leave one rule in both the current (MVC) and the old <filter> section under the same uuid.
-- They are two rules, so each can carry its own record: the section becomes part of a record's identity.
--
-- Idempotent: safe to re-run. Existing records keep the section they were last observed in.

ALTER TABLE rule_metadata DROP INDEX IF EXISTS uniq_rule;
ALTER TABLE rule_metadata ADD UNIQUE KEY IF NOT EXISTS uniq_rule_section (firewall_id, rule_kind, rule_ref, section);
