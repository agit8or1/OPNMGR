-- =============================================================================
-- OPNManager - Database Schema
-- =============================================================================
-- Generated from the reference installation for OPNManager v3.152.1.
-- Regenerate with: scripts/generate_schema.sh
--
-- This file creates the database, every table, and the static reference data
-- the application needs to start. It contains no user accounts, firewalls,
-- credentials or customer data.
--
-- Import:
--     mysql -u root -p < database/schema.sql
--
-- Then create the application database user (see README.md):
--     CREATE USER 'opnsense_user'@'localhost' IDENTIFIED BY 'your-password';
--     GRANT ALL PRIVILEGES ON opnsense_fw.* TO 'opnsense_user'@'localhost';
--     FLUSH PRIVILEGES;
--
-- Finally create your first admin account:
--     php scripts/create_admin.php
-- =============================================================================

CREATE DATABASE IF NOT EXISTS `opnsense_fw`
    DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
USE `opnsense_fw`;

-- -----------------------------------------------------------------------------
-- Table structure
-- -----------------------------------------------------------------------------
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `agent_checkins` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `agent_version` varchar(50) DEFAULT NULL,
  `checkin_time` timestamp NULL DEFAULT current_timestamp(),
  `wan_ip` varchar(45) DEFAULT NULL,
  `lan_ip` varchar(45) DEFAULT NULL,
  `opnsense_version` varchar(100) DEFAULT NULL,
  `uptime` varchar(50) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_time` (`firewall_id`,`checkin_time`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `agent_commands` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `command_id` varchar(64) NOT NULL,
  `command_type` varchar(32) NOT NULL,
  `command_data` text DEFAULT NULL,
  `status` enum('pending','executing','completed','failed') DEFAULT 'pending',
  `result` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `executed_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `command_id` (`command_id`),
  KEY `idx_firewall_id` (`firewall_id`),
  KEY `idx_status` (`status`),
  KEY `idx_command_id` (`command_id`),
  CONSTRAINT `agent_commands_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `agent_request_nonces` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `nonce` varchar(128) NOT NULL,
  `seen_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_firewall_nonce` (`firewall_id`,`nonce`),
  KEY `idx_seen_at` (`seen_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Short-lived nonce store; rows older than the signature window are pruned';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `agent_updates` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `from_version` varchar(20) DEFAULT NULL,
  `to_version` varchar(20) NOT NULL,
  `status` enum('pending','downloading','installing','completed','failed') DEFAULT 'pending',
  `update_script` text DEFAULT NULL,
  `error_message` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `started_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_status` (`firewall_id`,`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `ai_scan_findings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `report_id` int(11) NOT NULL,
  `source` enum('config','logs') DEFAULT 'config',
  `category` varchar(100) DEFAULT NULL,
  `severity` enum('info','low','medium','high','critical') DEFAULT NULL,
  `title` varchar(255) DEFAULT NULL,
  `description` text DEFAULT NULL,
  `recommendation` text DEFAULT NULL,
  `affected_rules` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_report` (`report_id`),
  KEY `idx_severity` (`severity`),
  CONSTRAINT `ai_scan_findings_ibfk_1` FOREIGN KEY (`report_id`) REFERENCES `ai_scan_reports` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `ai_scan_reports` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `config_snapshot_id` int(11) DEFAULT NULL,
  `scan_type` enum('config_only','config_with_logs') DEFAULT 'config_only',
  `provider` varchar(50) NOT NULL,
  `model` varchar(100) DEFAULT NULL,
  `overall_grade` varchar(5) DEFAULT NULL,
  `security_score` int(11) DEFAULT NULL,
  `risk_level` enum('low','medium','high','critical') DEFAULT NULL,
  `summary` text DEFAULT NULL,
  `recommendations` text DEFAULT NULL,
  `concerns` text DEFAULT NULL,
  `improvements` text DEFAULT NULL,
  `full_report` longtext DEFAULT NULL,
  `scan_duration` int(11) DEFAULT NULL,
  `prompt_tokens` int(11) DEFAULT NULL,
  `completion_tokens` int(11) DEFAULT NULL,
  `total_tokens` int(11) DEFAULT NULL,
  `created_at` datetime DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_created` (`created_at`),
  CONSTRAINT `ai_scan_reports_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `ai_settings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `provider` varchar(50) NOT NULL,
  `api_key` text NOT NULL,
  `model` varchar(100) DEFAULT NULL,
  `is_active` tinyint(1) DEFAULT 1,
  `created_at` datetime DEFAULT current_timestamp(),
  `updated_at` datetime DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_provider` (`provider`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_history` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `alert_level` enum('info','warning','critical') NOT NULL,
  `alert_type` varchar(100) NOT NULL COMMENT 'Type: firewall_offline, backup_failed, agent_timeout, cert_expiring, config_changed',
  `firewall_id` int(11) DEFAULT NULL,
  `subject` varchar(255) NOT NULL,
  `message` text NOT NULL,
  `recipients_count` int(11) DEFAULT 0,
  `notification_method` enum('email','pushover','both') NOT NULL,
  `sent_at` timestamp NULL DEFAULT current_timestamp(),
  `status` enum('sent','failed','partial') DEFAULT 'sent',
  `error_message` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_alert_level` (`alert_level`),
  KEY `idx_alert_type` (`alert_type`),
  KEY `idx_firewall_id` (`firewall_id`),
  KEY `idx_sent_at` (`sent_at`),
  CONSTRAINT `alert_history_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_incident_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `incident_id` bigint(20) NOT NULL,
  `event` enum('opened','updated','acknowledged','resolved','notified','suppressed','reopened','escalated') NOT NULL,
  `detail` varchar(512) DEFAULT NULL,
  `actor` varchar(64) DEFAULT NULL COMMENT 'Username, or NULL for system',
  `occurred_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_incident` (`incident_id`,`occurred_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_incidents` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `dedupe_key` varchar(191) DEFAULT NULL COMMENT 'Set while active, NULL once resolved, so UNIQUE dedupes only open incidents',
  `dedupe_source` varchar(191) NOT NULL COMMENT 'The key this incident was raised under, kept for history',
  `alert_type` varchar(64) NOT NULL COMMENT 'e.g. firewall.offline, gateway.down',
  `object_key` varchar(128) DEFAULT NULL COMMENT 'Sub-object, e.g. the gateway or tunnel name',
  `severity` enum('info','warning','critical') NOT NULL DEFAULT 'warning',
  `status` enum('open','acknowledged','resolved') NOT NULL DEFAULT 'open',
  `firewall_id` int(11) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `title` varchar(255) NOT NULL,
  `detail` text DEFAULT NULL,
  `metadata` text DEFAULT NULL COMMENT 'JSON, credential material scrubbed',
  `first_seen_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `last_seen_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `resolved_at` timestamp NULL DEFAULT NULL,
  `occurrence_count` int(11) NOT NULL DEFAULT 1,
  `acknowledged_at` timestamp NULL DEFAULT NULL,
  `acknowledged_by` varchar(64) DEFAULT NULL,
  `acknowledged_note` varchar(255) DEFAULT NULL,
  `notify_count` int(11) NOT NULL DEFAULT 0,
  `last_notified_at` timestamp NULL DEFAULT NULL,
  `suppressed` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 when notification was withheld, e.g. during maintenance',
  `suppressed_reason` varchar(128) DEFAULT NULL,
  `owner` varchar(128) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_active_dedupe` (`dedupe_key`),
  KEY `idx_status` (`status`),
  KEY `idx_type` (`alert_type`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_customer` (`customer_id`),
  KEY `idx_first_seen` (`first_seen_at`),
  KEY `idx_severity` (`severity`),
  KEY `idx_dedupe_source_status` (`dedupe_source`,`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_notifications` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `notification_name` varchar(100) NOT NULL,
  `notification_type` varchar(50) NOT NULL COMMENT 'email, pushover, webhook, slack, discord',
  `enabled` tinyint(1) DEFAULT 1,
  `config` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL COMMENT 'Type-specific configuration (email addresses, API keys, URLs, etc)' CHECK (json_valid(`config`)),
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `notification_name` (`notification_name`),
  KEY `idx_enabled` (`enabled`),
  KEY `idx_type` (`notification_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_policies` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `alert_type` varchar(50) NOT NULL,
  `firewall_id` int(11) NOT NULL DEFAULT 0,
  `object_key` varchar(191) NOT NULL DEFAULT '',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `threshold` varchar(50) DEFAULT NULL,
  `note` varchar(255) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_scope` (`alert_type`,`firewall_id`,`object_key`),
  KEY `idx_lookup` (`alert_type`,`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_settings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `setting_name` varchar(100) NOT NULL,
  `setting_value` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `setting_name` (`setting_name`),
  KEY `idx_setting_name` (`setting_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_trigger_notifications` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `trigger_id` int(11) NOT NULL,
  `notification_id` int(11) NOT NULL,
  `enabled` tinyint(1) DEFAULT 1,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_trigger_notification` (`trigger_id`,`notification_id`),
  KEY `idx_trigger` (`trigger_id`),
  KEY `idx_notification` (`notification_id`),
  CONSTRAINT `alert_trigger_notifications_ibfk_1` FOREIGN KEY (`trigger_id`) REFERENCES `alert_triggers` (`id`) ON DELETE CASCADE,
  CONSTRAINT `alert_trigger_notifications_ibfk_2` FOREIGN KEY (`notification_id`) REFERENCES `alert_notifications` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `alert_triggers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `trigger_name` varchar(100) NOT NULL,
  `trigger_type` varchar(50) NOT NULL COMMENT 'firewall_down, high_cpu, high_memory, low_disk, cert_expiring, backup_failed, etc',
  `description` text DEFAULT NULL,
  `enabled` tinyint(1) DEFAULT 1,
  `threshold_value` varchar(50) DEFAULT NULL COMMENT 'Threshold for numeric triggers (e.g., 80 for 80% CPU)',
  `threshold_duration` int(11) DEFAULT NULL COMMENT 'Duration in minutes before triggering',
  `check_interval` int(11) DEFAULT 5 COMMENT 'How often to check this trigger in minutes',
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `trigger_name` (`trigger_name`),
  KEY `idx_enabled` (`enabled`),
  KEY `idx_trigger_type` (`trigger_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `api_idempotency_keys` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `token_id` int(11) NOT NULL,
  `idem_key` varchar(100) NOT NULL COMMENT 'The client Idempotency-Key header',
  `request_sha256` char(64) NOT NULL COMMENT 'SHA-256 of method, path and canonical JSON body',
  `status_code` smallint(6) DEFAULT NULL COMMENT 'NULL while the first request runs',
  `response_body` mediumtext DEFAULT NULL COMMENT 'JSON body returned to the first request',
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_api_idem_token_key` (`token_id`,`idem_key`),
  KEY `idx_api_idem_created` (`created_at`),
  CONSTRAINT `fk_api_idem_token` FOREIGN KEY (`token_id`) REFERENCES `api_tokens` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `api_rate_limits` (
  `bucket` varchar(80) NOT NULL COMMENT 'tok:<token id> or fail:<source address>',
  `window_start` int(10) unsigned NOT NULL COMMENT 'Unix time of the start of the one-minute window',
  `hits` int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (`bucket`,`window_start`),
  KEY `idx_api_rate_window` (`window_start`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `api_tokens` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `name` varchar(100) NOT NULL,
  `token_prefix` varchar(16) NOT NULL COMMENT 'First characters of the token, shown in lists to recognise it',
  `token_sha256` char(64) NOT NULL COMMENT 'SHA-256 of the whole token, the token itself is never stored',
  `scopes` varchar(255) NOT NULL DEFAULT 'read' COMMENT 'Comma-separated: read, or read,write',
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `created_by` int(11) DEFAULT NULL,
  `expires_at` datetime DEFAULT NULL COMMENT 'NULL = does not expire',
  `last_used_at` datetime DEFAULT NULL,
  `last_used_ip` varchar(45) DEFAULT NULL,
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` int(11) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_api_token_sha256` (`token_sha256`),
  KEY `idx_api_token_user` (`user_id`),
  CONSTRAINT `fk_api_token_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `approved_commands` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `command_pattern` varchar(500) NOT NULL,
  `description` varchar(255) NOT NULL,
  `category` enum('system','network','packages','services','logs','security','agent','files','backup') NOT NULL,
  `risk_level` enum('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  `requires_confirmation` tinyint(1) DEFAULT 0,
  `timeout_seconds` int(11) DEFAULT 30,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_pattern` (`command_pattern`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `audit_log` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `occurred_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `actor_type` enum('user','agent','system','anonymous') NOT NULL DEFAULT 'system',
  `user_id` int(11) DEFAULT NULL,
  `username` varchar(64) DEFAULT NULL COMMENT 'Denormalised so history survives user deletion',
  `source_ip` varchar(45) DEFAULT NULL,
  `action` varchar(64) NOT NULL COMMENT 'Stable machine-readable action key, e.g. command.raw',
  `object_type` varchar(32) DEFAULT NULL COMMENT 'firewall, customer, site, user, setting, ...',
  `object_id` varchar(64) DEFAULT NULL,
  `firewall_id` int(11) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `success` tinyint(1) NOT NULL DEFAULT 1,
  `message` varchar(512) DEFAULT NULL,
  `metadata` text DEFAULT NULL COMMENT 'JSON. Never contains passwords, keys or MFA secrets',
  PRIMARY KEY (`id`),
  KEY `idx_occurred_at` (`occurred_at`),
  KEY `idx_action` (`action`),
  KEY `idx_user` (`user_id`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_customer` (`customer_id`),
  KEY `idx_success` (`success`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `backups` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) DEFAULT NULL,
  `backup_file` varchar(255) DEFAULT NULL,
  `description` varchar(255) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `backup_type` enum('manual','automated') DEFAULT 'manual',
  `file_size` bigint(20) DEFAULT NULL,
  `storage_path` varchar(512) DEFAULT NULL COMMENT 'Absolute path outside the document root; NULL means legacy /var/www/opnsense/backups',
  `checksum_sha256` char(64) DEFAULT NULL,
  `validated` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 when the stored file parsed as a usable OPNsense config',
  `validation_error` varchar(255) DEFAULT NULL,
  `uploaded_at` timestamp NULL DEFAULT NULL COMMENT 'When bytes actually arrived, as opposed to when the row was queued',
  `source_filename` varchar(255) DEFAULT NULL COMMENT 'Agent-supplied name, kept as a label only; never used as a path',
  PRIMARY KEY (`id`),
  KEY `idx_firewall_created` (`firewall_id`,`created_at`),
  KEY `idx_uploaded_at` (`uploaded_at`),
  CONSTRAINT `backups_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `bandwidth_test_lock` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `test_id` int(11) NOT NULL,
  `locked_at` timestamp NULL DEFAULT current_timestamp(),
  `lock_expires_at` timestamp NULL DEFAULT (current_timestamp() + interval 5 minute),
  PRIMARY KEY (`id`),
  KEY `idx_lock_expires` (`lock_expires_at`),
  KEY `bandwidth_test_lock_ibfk_1` (`firewall_id`),
  CONSTRAINT `bandwidth_test_lock_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `bandwidth_tests` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `test_type` enum('scheduled','manual') NOT NULL DEFAULT 'scheduled',
  `download_speed` decimal(10,2) DEFAULT NULL COMMENT 'Download speed in Mbps',
  `upload_speed` decimal(10,2) DEFAULT NULL COMMENT 'Upload speed in Mbps',
  `latency` decimal(8,2) DEFAULT NULL COMMENT 'Latency in ms',
  `test_server` varchar(255) DEFAULT NULL COMMENT 'Speed test server used',
  `test_status` enum('running','completed','failed') NOT NULL DEFAULT 'running',
  `error_message` text DEFAULT NULL,
  `test_duration` int(11) DEFAULT NULL COMMENT 'Test duration in seconds',
  `tested_at` timestamp NULL DEFAULT current_timestamp(),
  `streams` smallint(6) DEFAULT NULL,
  `iperf_version` varchar(16) DEFAULT NULL,
  `local_cpu_percent` smallint(5) unsigned DEFAULT NULL COMMENT 'iperf3 host_total: summed across threads, can exceed 100',
  `remote_cpu_percent` smallint(5) unsigned DEFAULT NULL COMMENT 'iperf3 remote_total: summed across threads, can exceed 100',
  `command_id` int(11) DEFAULT NULL,
  `engine` varchar(16) DEFAULT NULL,
  `jitter_ms` decimal(8,2) DEFAULT NULL,
  `packet_loss` decimal(6,2) DEFAULT NULL,
  `result_url` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_tested` (`firewall_id`,`tested_at`),
  CONSTRAINT `bandwidth_tests_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `bug_comments` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `bug_id` int(11) NOT NULL,
  `comment` text NOT NULL,
  `author` varchar(100) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_bug_id` (`bug_id`),
  CONSTRAINT `bug_comments_ibfk_1` FOREIGN KEY (`bug_id`) REFERENCES `bugs` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `bugs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `title` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `severity` enum('low','medium','high','critical') DEFAULT 'medium',
  `status` enum('open','in-progress','testing','resolved','closed') DEFAULT 'open',
  `component` varchar(100) DEFAULT NULL,
  `assigned_to` varchar(100) DEFAULT NULL,
  `reported_by` varchar(100) DEFAULT NULL,
  `version_found` varchar(20) DEFAULT NULL,
  `version_fixed` varchar(20) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `resolved_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_status` (`status`),
  KEY `idx_severity` (`severity`),
  KEY `idx_component` (`component`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `bulk_operation_targets` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `bulk_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `status` enum('queued','succeeded','failed','skipped') NOT NULL DEFAULT 'queued',
  `command_id` int(11) DEFAULT NULL,
  `detail` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_bulk` (`bulk_id`),
  KEY `idx_firewall` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `bulk_operations` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `operation` varchar(64) NOT NULL COMMENT 'Action id from the bulk catalogue',
  `parameters` text DEFAULT NULL COMMENT 'JSON, validated before dispatch',
  `risk_level` enum('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  `target_count` int(11) NOT NULL DEFAULT 0,
  `succeeded` int(11) NOT NULL DEFAULT 0,
  `failed` int(11) NOT NULL DEFAULT 0,
  `status` enum('running','completed','failed') NOT NULL DEFAULT 'running',
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_from_ip` varchar(45) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `completed_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_created` (`created_at`),
  KEY `idx_operation` (`operation`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `change_freezes` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `kind` enum('freeze','blackout') NOT NULL DEFAULT 'freeze',
  `scope` enum('fleet','customer','site','firewall') NOT NULL,
  `scope_id` int(11) DEFAULT NULL COMMENT 'NULL for fleet',
  `starts_at` datetime NOT NULL,
  `ends_at` datetime NOT NULL,
  `reason` varchar(255) NOT NULL,
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `cancelled_at` datetime DEFAULT NULL,
  `cancelled_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_cf_time` (`starts_at`,`ends_at`),
  KEY `idx_cf_scope` (`scope`,`scope_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `change_log` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `version` varchar(20) NOT NULL,
  `change_type` enum('feature','bugfix','improvement','security','breaking','update_applied') DEFAULT NULL,
  `component` varchar(100) DEFAULT NULL,
  `title` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `author` varchar(100) DEFAULT NULL,
  `commit_hash` varchar(40) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_version` (`version`),
  KEY `idx_change_type` (`change_type`),
  KEY `idx_component` (`component`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `change_overrides` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `deployment_id` int(11) NOT NULL,
  `reason` varchar(512) NOT NULL,
  `expires_at` datetime NOT NULL,
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_co_dep` (`deployment_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `changelog_entries` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `version` varchar(20) NOT NULL,
  `release_date` date NOT NULL,
  `description` text NOT NULL,
  `changes` longtext NOT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_by` varchar(100) DEFAULT NULL,
  `is_published` tinyint(1) DEFAULT 1,
  PRIMARY KEY (`id`),
  KEY `idx_version` (`version`),
  KEY `idx_date` (`release_date`),
  KEY `idx_published` (`is_published`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `circuit_links` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `circuit_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `wan_interface` varchar(64) DEFAULT NULL,
  `gateway_name` varchar(64) DEFAULT NULL COMMENT 'firewall_gateways.name; carrier failures need it',
  `role` enum('primary','backup') NOT NULL DEFAULT 'primary',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_circuit_link` (`circuit_id`,`firewall_id`),
  KEY `idx_link_firewall` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `circuit_reports` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `circuit_id` int(11) NOT NULL,
  `customer_id` int(11) NOT NULL,
  `timezone` varchar(64) NOT NULL,
  `period_start` int(10) unsigned NOT NULL,
  `period_end` int(10) unsigned NOT NULL,
  `html_path` varchar(512) NOT NULL,
  `html_sha256` char(64) NOT NULL,
  `csv_path` varchar(512) NOT NULL,
  `csv_sha256` char(64) NOT NULL,
  `snapshot_sha256` char(64) NOT NULL,
  `breach` tinyint(1) DEFAULT NULL COMMENT '1 breach, 0 met, NULL no SLA or not measurable',
  `generated_by` varchar(64) DEFAULT NULL,
  `generated_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_cr_circuit` (`circuit_id`,`generated_at`),
  KEY `idx_cr_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `circuit_test_log` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `circuit_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `verdict` enum('allowed','refused') NOT NULL,
  `reason` varchar(255) NOT NULL,
  `estimated_mb` decimal(12,2) DEFAULT NULL,
  `used_mb` decimal(12,2) DEFAULT NULL COMMENT 'Budget used this local month before the decision',
  `decided_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_ctl_circuit` (`circuit_id`,`decided_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `circuits` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `customer_id` int(11) NOT NULL,
  `site_id` int(11) DEFAULT NULL,
  `name` varchar(120) NOT NULL,
  `provider` varchar(120) NOT NULL,
  `account_ref` varchar(120) DEFAULT NULL COMMENT 'Provider account or circuit reference (not a credential)',
  `contact_name` varchar(120) DEFAULT NULL,
  `contact_phone` varchar(50) DEFAULT NULL,
  `contact_email` varchar(190) DEFAULT NULL,
  `plan_down_mbps` int(11) DEFAULT NULL,
  `plan_up_mbps` int(11) DEFAULT NULL,
  `monthly_cost` decimal(12,2) DEFAULT NULL,
  `currency` char(3) DEFAULT NULL,
  `contract_start` date DEFAULT NULL,
  `contract_end` date DEFAULT NULL,
  `sla_availability_pct` decimal(7,4) DEFAULT NULL COMMENT 'Contracted availability, e.g. 99.9000; NULL = no SLA recorded',
  `sla_window` enum('month','quarter','year') NOT NULL DEFAULT 'month',
  `sla_min_outage_minutes` int(11) NOT NULL DEFAULT 0 COMMENT 'Outages shorter than this are excluded by the contract',
  `sla_exclusions` text DEFAULT NULL COMMENT 'Contract exclusion wording, printed in dispute reports',
  `test_consent` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Customer agreed to bandwidth tests on this circuit',
  `test_window_start` time DEFAULT NULL COMMENT 'Local (site time zone) start of the allowed test window',
  `test_window_end` time DEFAULT NULL,
  `test_window_days` varchar(32) DEFAULT NULL COMMENT 'Comma-separated day numbers, 0=Sunday; NULL = every day',
  `test_max_concurrent` tinyint(4) NOT NULL DEFAULT 1 COMMENT 'Speed tests in flight at once across this circuit''s firewalls',
  `test_budget_mb` int(11) NOT NULL DEFAULT 0 COMMENT 'Monthly data budget for tests in MB; 0 = no tests',
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `notes` text DEFAULT NULL,
  `outage_down_since` datetime DEFAULT NULL COMMENT 'Probable carrier failure first seen (incident state)',
  `outage_clear_since` datetime DEFAULT NULL COMMENT 'Recovered at; the incident resolves after the hold-down',
  `outage_flaps` int(11) NOT NULL DEFAULT 0 COMMENT 'Reconnects inside the hold-down of the current outage',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_circuit_customer` (`customer_id`),
  KEY `idx_circuit_site` (`site_id`),
  KEY `idx_circuit_provider` (`provider`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `config_baselines` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `backup_id` int(11) NOT NULL COMMENT 'The backups row declared correct',
  `config_hash` char(64) NOT NULL COMMENT 'Canonical fingerprint of that config',
  `section_hashes` text DEFAULT NULL COMMENT 'JSON map of section => hash, for section-level drift',
  `set_by_user_id` int(11) DEFAULT NULL,
  `set_by_username` varchar(64) DEFAULT NULL,
  `set_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `notes` varchar(255) DEFAULT NULL,
  `is_current` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Superseded baselines are retained for history',
  PRIMARY KEY (`id`),
  KEY `idx_firewall_current` (`firewall_id`,`is_current`),
  KEY `idx_backup` (`backup_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `config_drift` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `baseline_id` int(11) NOT NULL,
  `current_backup_id` int(11) DEFAULT NULL,
  `current_hash` char(64) DEFAULT NULL,
  `status` enum('match','drifted','unknown','error') NOT NULL DEFAULT 'unknown',
  `sections_changed` text DEFAULT NULL COMMENT 'JSON: added / removed / modified section names',
  `change_count` int(11) NOT NULL DEFAULT 0,
  `first_detected_at` timestamp NULL DEFAULT NULL,
  `last_checked_at` timestamp NULL DEFAULT NULL,
  `acknowledged_at` timestamp NULL DEFAULT NULL,
  `acknowledged_by` varchar(64) DEFAULT NULL,
  `acknowledged_note` varchar(255) DEFAULT NULL,
  `detail` text DEFAULT NULL COMMENT 'Error text when status = error',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_firewall` (`firewall_id`),
  KEY `idx_status` (`status`),
  KEY `idx_first_detected` (`first_detected_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Current drift state per firewall; one row per firewall';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `config_ownership_decisions` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `action` enum('classify','exception','adopt','revert_proposal') NOT NULL,
  `classification` enum('planned','local_emergency','accepted_exception','unexpected','unresolved') DEFAULT NULL,
  `path` varchar(255) DEFAULT NULL COMMENT 'Config path (prefix for an exception); NULL = whole config',
  `diff_hash` char(64) DEFAULT NULL COMMENT 'sha256 of path|change|from|to: a new change to the path is a new difference',
  `baseline_id` int(11) DEFAULT NULL COMMENT 'Baseline the difference was measured against (or the new one, for adopt)',
  `observed_backup_id` int(11) DEFAULT NULL COMMENT 'Backup the difference was observed in',
  `owner` varchar(128) DEFAULT NULL,
  `reason` varchar(512) NOT NULL,
  `expires_at` datetime DEFAULT NULL COMMENT 'Required for an exception',
  `detail_json` mediumtext DEFAULT NULL COMMENT 'Reviewed differences, or the draft revert operations (no secrets)',
  `status` enum('active','draft','superseded','revoked') NOT NULL DEFAULT 'active',
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_cod_fw` (`firewall_id`,`status`),
  KEY `idx_cod_hash` (`diff_hash`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `config_restores` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `backup_id` int(11) NOT NULL COMMENT 'The configuration being restored',
  `pre_restore_backup_id` int(11) DEFAULT NULL COMMENT 'Snapshot taken before overwriting',
  `status` enum('pending','pre_backup','dispatched','verifying','succeeded','failed','cancelled') NOT NULL DEFAULT 'pending',
  `command_id` int(11) DEFAULT NULL,
  `fetch_token` char(64) DEFAULT NULL COMMENT 'Single-use token the agent presents to fetch the config',
  `token_used_at` timestamp NULL DEFAULT NULL,
  `requested_by_user_id` int(11) DEFAULT NULL,
  `requested_by_username` varchar(64) DEFAULT NULL,
  `requested_from_ip` varchar(45) DEFAULT NULL,
  `reason` varchar(255) DEFAULT NULL,
  `detail` text DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `dispatched_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `checkin_before` timestamp NULL DEFAULT NULL COMMENT 'Last check-in at dispatch, so a later one proves the agent returned',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fetch_token` (`fetch_token`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `config_snapshots` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `config_hash` varchar(64) NOT NULL,
  `config_data` longtext DEFAULT NULL,
  `rule_count` int(11) DEFAULT NULL,
  `interface_count` int(11) DEFAULT NULL,
  `created_at` datetime DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_hash` (`config_hash`),
  CONSTRAINT `config_snapshots_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_connections` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `uuid` char(36) NOT NULL COMMENT 'Our connection id (the peer''s client_id when it calls us)',
  `peer_connection_id` char(36) DEFAULT NULL COMMENT 'The peer''s connection id (our client_id when we call it)',
  `role` enum('initiator','responder') NOT NULL,
  `flow` enum('code','qc-bootstrap/1') NOT NULL DEFAULT 'code',
  `state` enum('pending_pairing','awaiting_peer_approval','awaiting_local_approval','active','suspended','revoked','rejected','expired') NOT NULL DEFAULT 'pending_pairing',
  `peer_app_type` varchar(40) NOT NULL DEFAULT '',
  `peer_display_name` varchar(120) NOT NULL DEFAULT '',
  `peer_app_version` varchar(40) NOT NULL DEFAULT '',
  `peer_installation_id` char(36) DEFAULT NULL,
  `peer_origin` varchar(255) NOT NULL DEFAULT '' COMMENT 'https://host[:port] verified at pairing; links are built only from this',
  `peer_discovery_url` varchar(512) NOT NULL DEFAULT '',
  `peer_endpoints` text DEFAULT NULL COMMENT 'JSON endpoints from the peer discovery document',
  `negotiated_extensions` varchar(500) NOT NULL DEFAULT '{}' COMMENT 'JSON {name: version}, fixed at pairing',
  `sas` char(9) DEFAULT NULL COMMENT 'Short authentication string both administrators compared',
  `transcript_hash` char(64) DEFAULT NULL,
  `request_id` varchar(64) DEFAULT NULL,
  `request_jti` varchar(128) DEFAULT NULL,
  `local_scopes_granted` varchar(1000) NOT NULL DEFAULT '' COMMENT 'What the peer may do here (space separated)',
  `peer_scopes_granted` varchar(1000) NOT NULL DEFAULT '' COMMENT 'What we may do at the peer',
  `scopes_requested` varchar(1000) NOT NULL DEFAULT '' COMMENT 'What we asked the peer for',
  `peer_requested_scopes` varchar(1000) NOT NULL DEFAULT '' COMMENT 'What the peer asked us for',
  `private_network` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Administrator allowed a private-range peer address',
  `tokens_not_before` int(11) DEFAULT NULL COMMENT 'Tokens issued before this unix time are refused (suspend/rotate)',
  `created_by` varchar(100) DEFAULT NULL,
  `approved_by` varchar(100) DEFAULT NULL,
  `approved_at` datetime DEFAULT NULL,
  `last_success_at` datetime DEFAULT NULL,
  `last_error` varchar(255) DEFAULT NULL,
  `last_error_at` datetime DEFAULT NULL,
  `last_event_in_at` datetime DEFAULT NULL,
  `last_event_out_at` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  `peer_events` text DEFAULT NULL COMMENT 'JSON event types the peer accepts (its discovery `events`)',
  `sync_inventory` tinyint(1) NOT NULL DEFAULT 0,
  `sync_health` tinyint(1) NOT NULL DEFAULT 0,
  `sync_vpn` tinyint(1) NOT NULL DEFAULT 0,
  `sync_posture` tinyint(1) NOT NULL DEFAULT 0,
  `sync_drift` tinyint(1) NOT NULL DEFAULT 0,
  `share_hardware` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Send model and serial number in inventory',
  `last_sync_at` datetime DEFAULT NULL,
  `directory_schedule` enum('off','daily','weekly') NOT NULL DEFAULT 'off' COMMENT 'Scheduled customer directory preview; previews never apply anything',
  `directory_last_preview_at` datetime DEFAULT NULL,
  `peer_cert_expires_at` datetime DEFAULT NULL COMMENT 'Peer TLS certificate expiry seen at the last Test connection',
  `sync_health_seconds` int(11) NOT NULL DEFAULT 300 COMMENT 'Health and VPN: at most this often unless connectivity changes',
  `sync_reconcile_seconds` int(11) NOT NULL DEFAULT 86400 COMMENT 'Full reconciliation snapshot interval',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_uuid` (`uuid`),
  KEY `idx_peer` (`peer_installation_id`),
  KEY `idx_state` (`state`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_directory_exports` (
  `connection_id` int(11) NOT NULL,
  `customer_id` int(11) NOT NULL,
  `selected_by` varchar(100) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`connection_id`,`customer_id`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_directory_links` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `link_key` char(64) NOT NULL,
  `connection_id` int(11) NOT NULL,
  `owner_id` varchar(64) NOT NULL COMMENT 'The operator: this installation (OPNManager serves one MSP)',
  `peer_installation_id` char(36) NOT NULL,
  `remote_id` varchar(128) NOT NULL COMMENT 'The peer''s stable customer id',
  `customer_id` int(11) NOT NULL,
  `last_label` varchar(200) NOT NULL COMMENT 'Name at the last synchronisation',
  `authority` enum('hub','local') NOT NULL DEFAULT 'hub' COMMENT 'Which side owns the name: hub = the peer''s renames are proposed; local = OPNManager keeps it',
  `origin` enum('import','link') NOT NULL COMMENT 'created here from the peer, or linked to an existing customer',
  `created_by` varchar(100) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `last_synced_at` datetime DEFAULT NULL,
  `last_seen_at` datetime DEFAULT NULL COMMENT 'Last time the peer''s directory still listed it (absence never deletes)',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_link_key` (`link_key`),
  UNIQUE KEY `uniq_conn_customer` (`connection_id`,`customer_id`),
  KEY `idx_conn` (`connection_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_directory_runs` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `connection_id` int(11) NOT NULL,
  `kind` enum('preview','scheduled','commit','export') NOT NULL,
  `counts` varchar(500) NOT NULL DEFAULT '{}' COMMENT 'JSON counts by action or outcome',
  `error` varchar(255) DEFAULT NULL,
  `actor` varchar(100) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_conn` (`connection_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_inbound_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `connection_id` int(11) NOT NULL,
  `event_id` char(36) NOT NULL,
  `event_type` varchar(64) NOT NULL,
  `tenant` varchar(128) NOT NULL DEFAULT '',
  `customer_id` int(11) DEFAULT NULL,
  `correlation_id` varchar(128) NOT NULL DEFAULT '',
  `causation_id` varchar(128) NOT NULL DEFAULT '',
  `data` mediumtext DEFAULT NULL COMMENT 'Event data after unknown members were dropped (PROTOCOL.md 3)',
  `subject_key` varchar(128) DEFAULT NULL,
  `revision` bigint(20) DEFAULT NULL,
  `state` enum('received','processed','ignored','failed') NOT NULL DEFAULT 'received',
  `attempts` int(11) NOT NULL DEFAULT 0,
  `last_error` varchar(255) DEFAULT NULL,
  `received_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `processed_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_event` (`connection_id`,`event_id`),
  KEY `idx_state` (`state`,`received_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_keys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `connection_id` int(11) NOT NULL,
  `owner` enum('local','peer') NOT NULL,
  `kid` varchar(64) NOT NULL,
  `state` enum('staged','active','retiring','retired','failed') NOT NULL,
  `public_jwk` varchar(500) NOT NULL,
  `private_key_enc` varchar(255) DEFAULT NULL COMMENT 'a8ck1 envelope; NULL for peer keys and once retired (wiped)',
  `activated_at` int(11) DEFAULT NULL,
  `retire_after` int(11) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_conn_kid` (`connection_id`,`owner`,`kid`),
  KEY `idx_conn` (`connection_id`,`owner`,`state`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_mapping_history` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `connection_id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `action` varchar(32) NOT NULL,
  `detail` varchar(500) NOT NULL DEFAULT '',
  `actor` varchar(100) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_conn` (`connection_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_pairing` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `kind` enum('code_invitation','qc_initiator','qc_responder') NOT NULL,
  `code_hash` char(64) DEFAULT NULL COMMENT 'HMAC of the pairing code (code_invitation) or SHA-256 of the authorisation code (qc_responder)',
  `attempt` char(36) DEFAULT NULL COMMENT 'Quick Connect attempt id',
  `state_hash` char(64) DEFAULT NULL COMMENT 'SHA-256 of the browser state (qc_initiator)',
  `connection_id` int(11) DEFAULT NULL,
  `data` text DEFAULT NULL COMMENT 'Non-secret attempt data (JSON); PKCE verifier stored encrypted',
  `created_by` varchar(100) DEFAULT NULL,
  `expires_at` int(11) NOT NULL,
  `used_at` datetime DEFAULT NULL,
  `failed_attempts` int(11) NOT NULL DEFAULT 0,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_kind` (`kind`,`expires_at`),
  KEY `idx_attempt` (`attempt`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_qc_reviews` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `review_hash` char(64) NOT NULL COMMENT 'SHA-256 of the review id put in the form',
  `invitation_hash` char(64) NOT NULL COMMENT 'SHA-256 of the invitation JWS (re-display without re-verifying)',
  `user_id` int(11) NOT NULL COMMENT 'The administrator who opened it',
  `session_binding` char(64) NOT NULL COMMENT 'Keyed hash of that administrator''s session token',
  `invitation` text NOT NULL COMMENT 'The invitation JWS as received (public: signed by the initiator key)',
  `initiator_jwk` varchar(500) NOT NULL,
  `browser_state` varchar(128) NOT NULL COMMENT 'The initiator''s state, returned on the redirect',
  `expires_at` int(11) NOT NULL COMMENT 'Invitation exp + skew',
  `decision` enum('approved','denied') DEFAULT NULL,
  `decided_at` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_review` (`review_hash`),
  KEY `idx_invitation` (`invitation_hash`,`user_id`),
  KEY `idx_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_qc_source_rules` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `connection_id` int(11) NOT NULL,
  `pairing_id` int(11) NOT NULL COMMENT 'connect_pairing row (kind qc_responder) of the attempt',
  `purpose` enum('pairing') NOT NULL DEFAULT 'pairing',
  `nets` varchar(1000) NOT NULL COMMENT 'JSON list of canonical networks from the signed invitation egress',
  `expires_at` int(11) NOT NULL COMMENT 'At most authorisation + 900 s',
  `removed_at` datetime DEFAULT NULL COMMENT 'Set when the attempt failed, was rejected or revoked',
  `observed_source` varchar(45) DEFAULT NULL COMMENT 'Source address of the successful exchange',
  `first_seen_at` datetime DEFAULT NULL,
  `last_seen_at` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_conn` (`connection_id`,`expires_at`),
  KEY `idx_pairing` (`pairing_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_replay` (
  `namespace` varchar(32) NOT NULL,
  `value_hash` char(64) NOT NULL COMMENT 'sha256 of the key: no raw value stored',
  `expires_at` int(11) NOT NULL,
  PRIMARY KEY (`namespace`,`value_hash`),
  KEY `idx_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_subject_revisions` (
  `connection_id` int(11) NOT NULL,
  `subject_key` varchar(128) NOT NULL,
  `revision` bigint(20) NOT NULL,
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`connection_id`,`subject_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_sync_cursor` (
  `subject_key` char(64) NOT NULL,
  `revision` bigint(20) NOT NULL,
  `payload_hash` char(64) NOT NULL,
  PRIMARY KEY (`subject_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_sync_exclusions` (
  `connection_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `excluded_by` varchar(100) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`connection_id`,`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_sync_receipt` (
  `event_key` char(64) NOT NULL,
  `subject_key` char(64) NOT NULL,
  `payload_hash` char(64) NOT NULL,
  `outcome` varchar(16) NOT NULL,
  `received_at` bigint(20) NOT NULL,
  PRIMARY KEY (`event_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_sync_state` (
  `connection_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `kind` enum('inventory','health','vpn','posture','drift') NOT NULL,
  `revision` bigint(20) NOT NULL DEFAULT 0,
  `state_hash` char(64) DEFAULT NULL COMMENT 'sha256 of the last data accepted by the peer (without volatile members)',
  `sent_at` datetime DEFAULT NULL,
  `pending_hash` char(64) DEFAULT NULL COMMENT 'State that failed to send; retried next run',
  `last_error` varchar(255) DEFAULT NULL,
  `removed` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'removed=true already sent for this firewall',
  `marker` varchar(32) DEFAULT NULL COMMENT 'health: connectivity|stale last sent (a change bypasses the 5-minute limit)',
  `customer_id` int(11) DEFAULT NULL COMMENT 'Customer the state was last sent under (tenant of a later removal)',
  PRIMARY KEY (`connection_id`,`firewall_id`,`kind`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `connect_tenant_grants` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `connection_id` int(11) NOT NULL,
  `direction` enum('local','peer') NOT NULL,
  `customer_id` int(11) DEFAULT NULL COMMENT 'Our customer (both directions, when mapped)',
  `remote_tenant_id` varchar(128) NOT NULL COMMENT 'The other side''s tenant id',
  `remote_label` varchar(200) NOT NULL DEFAULT '',
  `scopes` varchar(500) NOT NULL DEFAULT '',
  `active` tinyint(1) NOT NULL DEFAULT 1,
  `granted_by` varchar(100) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_grant` (`connection_id`,`direction`,`remote_tenant_id`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `customer_probe_checks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `probe_id` int(11) NOT NULL,
  `check_type` enum('dns','vpn_service','internet_service') NOT NULL COMMENT 'dns: resolve a name; vpn_service: TCP to a private address across the VPN; internet_service: HTTPS to a public host',
  `label` varchar(100) NOT NULL,
  `target` varchar(255) NOT NULL COMMENT 'dns: hostname; vpn_service: host:port; internet_service: https URL',
  `resolver` varchar(45) DEFAULT NULL COMMENT 'dns only: ask this internal resolver instead of the system one',
  `expect` varchar(64) DEFAULT NULL COMMENT 'dns: address or CIDR the answer must be in; internet_service: HTTP status',
  `required` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Gates ring promotion when the campaign uses customer checks',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_probe` (`probe_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `customer_probe_results` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `probe_id` int(11) NOT NULL,
  `check_id` int(11) NOT NULL,
  `ok` tinyint(1) NOT NULL,
  `latency_ms` int(11) DEFAULT NULL,
  `detail` varchar(255) DEFAULT NULL,
  `observed_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'When the manager received it; the probe clock is not trusted',
  PRIMARY KEY (`id`),
  KEY `idx_check_time` (`check_id`,`observed_at`),
  KEY `idx_probe_time` (`probe_id`,`observed_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `customer_probes` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `customer_id` int(11) NOT NULL COMMENT 'Tenant. The probe and every firewall it covers belong to it',
  `firewall_id` int(11) NOT NULL COMMENT 'The firewall (or one CARP member) the probe sits behind',
  `name` varchar(100) NOT NULL,
  `kind` enum('standalone','rem0te') NOT NULL DEFAULT 'standalone',
  `token_hash` char(64) NOT NULL COMMENT 'sha256 of the probe token; the token itself is shown once',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `interval_seconds` int(11) NOT NULL DEFAULT 60,
  `last_seen_at` timestamp NULL DEFAULT NULL,
  `last_seen_ip` varchar(45) DEFAULT NULL,
  `probe_version` varchar(32) DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_token` (`token_hash`),
  KEY `idx_customer` (`customer_id`),
  KEY `idx_firewall` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `customers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `contact_person` varchar(255) DEFAULT NULL,
  `email` varchar(255) DEFAULT NULL,
  `phone` varchar(50) DEFAULT NULL,
  `address` text DEFAULT NULL,
  `notes` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `code` varchar(32) DEFAULT NULL COMMENT 'Short customer code used in search and reports',
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `timezone` varchar(64) DEFAULT NULL,
  `tags` varchar(255) DEFAULT NULL COMMENT 'Comma-separated labels',
  `maintenance_window_start` time DEFAULT NULL,
  `maintenance_window_end` time DEFAULT NULL,
  `maintenance_window_days` varchar(32) DEFAULT NULL COMMENT 'Comma-separated day numbers, 0=Sunday',
  `window_auto_update` tinyint(1) DEFAULT NULL COMMENT 'Install available updates automatically in the maintenance window (NULL = off)',
  `window_auto_reboot` tinyint(1) DEFAULT NULL COMMENT 'Reboot in the window when an automatic update requires it (NULL = no)',
  `legal_hold` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Blocks deletion of the customer, its firewalls and backups',
  `legal_hold_reason` varchar(255) DEFAULT NULL,
  `legal_hold_set_by` varchar(64) DEFAULT NULL,
  `legal_hold_set_at` datetime DEFAULT NULL,
  `offboarded_at` datetime DEFAULT NULL COMMENT 'Set by the offboarding workflow; history is kept',
  `offboarded_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`),
  KEY `idx_customers_name` (`name`),
  KEY `idx_is_active` (`is_active`),
  KEY `idx_code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `cve_epss` (
  `cve` varchar(20) NOT NULL,
  `epss` decimal(6,5) NOT NULL COMMENT 'probability of exploitation in the next 30 days (0-1)',
  `percentile` decimal(6,5) NOT NULL COMMENT 'share of all scored CVEs at or below this score (0-1)',
  `score_date` date DEFAULT NULL,
  PRIMARY KEY (`cve`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `cve_intel_sources` (
  `source` varchar(16) NOT NULL,
  `version` varchar(64) DEFAULT NULL COMMENT 'KEV catalogVersion, or the EPSS score date',
  `entries` int(11) NOT NULL DEFAULT 0,
  `etag` varchar(255) DEFAULT NULL,
  `last_modified` varchar(64) DEFAULT NULL,
  `last_attempt_at` datetime DEFAULT NULL,
  `last_success_at` datetime DEFAULT NULL,
  `next_refresh_at` datetime DEFAULT NULL,
  `consecutive_failures` int(11) NOT NULL DEFAULT 0,
  `last_error` varchar(500) DEFAULT NULL,
  PRIMARY KEY (`source`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `cve_kev` (
  `cve` varchar(20) NOT NULL,
  `vendor` varchar(120) NOT NULL DEFAULT '',
  `product` varchar(160) NOT NULL DEFAULT '',
  `name` varchar(255) NOT NULL DEFAULT '',
  `date_added` date DEFAULT NULL,
  `due_date` date DEFAULT NULL,
  `ransomware` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'CISA: known use in ransomware campaigns',
  PRIMARY KEY (`cve`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `dashboard_favorites` (
  `user_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`user_id`,`firewall_id`),
  KEY `idx_firewall` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `dashboard_layouts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `name` varchar(64) NOT NULL,
  `layout_json` mediumtext NOT NULL COMMENT '{"lg":[{id,type,x,y,w,h,config}],"sm":[...]|null}',
  `settings_json` text NOT NULL COMMENT 'refresh, density, summary cards, filters, map view',
  `schema_version` smallint(6) NOT NULL DEFAULT 1,
  `revision` int(11) NOT NULL DEFAULT 1,
  `is_default` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'the layout opened when the dashboard loads',
  `source_template_id` int(11) DEFAULT NULL COMMENT 'template this copy was made from; locked widgets are enforced',
  `source_template_version` int(11) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_user_name` (`user_id`,`name`),
  KEY `idx_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `dashboard_template_versions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `template_id` int(11) NOT NULL,
  `version` int(11) NOT NULL,
  `name` varchar(64) NOT NULL,
  `description` varchar(255) NOT NULL DEFAULT '',
  `layout_json` mediumtext NOT NULL,
  `settings_json` text NOT NULL,
  `locked_json` text NOT NULL,
  `roles` varchar(255) NOT NULL DEFAULT '',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_template_version` (`template_id`,`version`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `dashboard_templates` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(64) NOT NULL,
  `description` varchar(255) NOT NULL DEFAULT '',
  `layout_json` mediumtext NOT NULL,
  `settings_json` text NOT NULL,
  `locked_json` text NOT NULL COMMENT 'widget instance ids whose position, size and presence are locked in copies',
  `schema_version` smallint(6) NOT NULL DEFAULT 1,
  `version` int(11) NOT NULL DEFAULT 1,
  `roles` varchar(255) NOT NULL DEFAULT '' COMMENT 'comma-separated roles this template is the starting layout for',
  `new_user_default` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'starting layout for roles without an assigned template',
  `created_by` varchar(64) DEFAULT NULL,
  `updated_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `dashboard_user_prefs` (
  `user_id` int(11) NOT NULL,
  `prefs_json` text NOT NULL COMMENT 'filter presets, NOC rotation and display options',
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `detected_threats` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `log_analysis_id` int(11) NOT NULL,
  `threat_type` varchar(100) NOT NULL,
  `source_ip` varchar(45) DEFAULT NULL,
  `destination_ip` varchar(45) DEFAULT NULL,
  `port` int(11) DEFAULT NULL,
  `protocol` varchar(20) DEFAULT NULL,
  `severity` enum('info','low','medium','high','critical') DEFAULT 'medium',
  `description` text DEFAULT NULL,
  `first_seen` timestamp NULL DEFAULT current_timestamp(),
  `last_seen` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `occurrence_count` int(11) DEFAULT 1,
  `is_resolved` tinyint(1) DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `log_analysis_id` (`log_analysis_id`),
  KEY `idx_threat_type` (`threat_type`),
  KEY `idx_source_ip` (`source_ip`),
  KEY `idx_severity` (`severity`),
  KEY `idx_is_resolved` (`is_resolved`),
  CONSTRAINT `detected_threats_ibfk_1` FOREIGN KEY (`log_analysis_id`) REFERENCES `log_analysis_results` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `documentation_pages` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `page_key` varchar(50) NOT NULL,
  `title` varchar(255) NOT NULL,
  `content` longtext NOT NULL,
  `category` varchar(50) NOT NULL,
  `display_order` int(11) DEFAULT 0,
  `last_updated` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `updated_by` varchar(100) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `page_key` (`page_key`),
  KEY `idx_category` (`category`),
  KEY `idx_page_key` (`page_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `emergency_block_targets` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `block_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `status` enum('queued','enforced','failed','not_ready','refused','removing','remove_failed','removed','expired') NOT NULL DEFAULT 'queued',
  `command_id` int(11) DEFAULT NULL,
  `remove_command_id` int(11) DEFAULT NULL,
  `detail` varchar(500) DEFAULT NULL,
  `confirmed_at` datetime DEFAULT NULL,
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  `remove_attempts` int(11) NOT NULL DEFAULT 0 COMMENT 'Removal commands sent for this firewall',
  `next_retry_at` datetime DEFAULT NULL COMMENT 'When emergency_reconcile retries a failed removal; NULL = no automatic retry',
  `last_error` varchar(500) DEFAULT NULL COMMENT 'Why the last removal attempt failed',
  `removed_at` datetime DEFAULT NULL COMMENT 'When the firewall confirmed the removal',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_block_fw` (`block_id`,`firewall_id`),
  KEY `idx_fw` (`firewall_id`,`status`),
  KEY `idx_retry` (`status`,`next_retry_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `emergency_blocks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `value` varchar(64) NOT NULL COMMENT 'Canonical IP or CIDR',
  `scope_type` enum('firewall','customer','customers','fleet') NOT NULL,
  `scope_ids` text DEFAULT NULL COMMENT 'JSON list of firewall or customer ids, as chosen',
  `reason` varchar(500) NOT NULL,
  `ticket` varchar(128) DEFAULT NULL,
  `duration_seconds` int(11) DEFAULT NULL COMMENT 'NULL = permanent',
  `expires_at` datetime DEFAULT NULL,
  `status` enum('active','removing','expired','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `removed_by` varchar(64) DEFAULT NULL,
  `removed_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_status` (`status`,`expires_at`),
  KEY `idx_value` (`value`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `enrollment_tokens` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `token` varchar(64) NOT NULL,
  `firewall_id` int(11) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `expires_at` timestamp NOT NULL,
  `used` tinyint(1) DEFAULT 0,
  `used_at` timestamp NULL DEFAULT NULL,
  `hardware_id` varchar(64) DEFAULT NULL,
  `claim_proof_sha256` char(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `token` (`token`),
  KEY `idx_token` (`token`),
  KEY `idx_expires` (`expires_at`),
  KEY `idx_firewall_id` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `exposure_accepted_risks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `finding_key` varchar(64) NOT NULL,
  `reason` varchar(500) NOT NULL,
  `owner` varchar(128) NOT NULL,
  `expires_at` datetime DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_fw` (`firewall_id`,`finding_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `exposure_assessments` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `score` int(11) NOT NULL,
  `band` varchar(16) NOT NULL,
  `coverage_pct` int(11) NOT NULL COMMENT 'Checks assessed / checks defined',
  `confidence` enum('high','medium','low') NOT NULL,
  `findings` mediumtext NOT NULL COMMENT 'JSON: contributions with evidence, points, remediation',
  `computed_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_fw_time` (`firewall_id`,`computed_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `features` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `category` varchar(100) NOT NULL,
  `status` enum('planned','development','production','deprecated') DEFAULT 'planned',
  `version` varchar(20) DEFAULT NULL,
  `description` text DEFAULT NULL,
  `requires_agent` tinyint(1) DEFAULT 0,
  `api_enabled` tinyint(1) DEFAULT 0,
  `multi_tenant` tinyint(1) DEFAULT 0,
  `tech_details` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`tech_details`)),
  `created_at` datetime DEFAULT current_timestamp(),
  `updated_at` datetime DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_feature` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_acme_secrets` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `provider` varchar(32) NOT NULL COMMENT 'DNS provider id, for example cloudflare',
  `secret_enc` text NOT NULL COMMENT 'Encrypted JSON of the provider credentials',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_fw_acme_secret_fw` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_agent_pings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `latency_ms` float NOT NULL,
  `ping_number` int(11) DEFAULT 1,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_firewall_time` (`firewall_id`,`created_at`),
  CONSTRAINT `firewall_agent_pings_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_agents` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `agent_version` varchar(20) DEFAULT NULL,
  `agent_type` varchar(20) DEFAULT 'primary',
  `last_checkin` timestamp NULL DEFAULT current_timestamp(),
  `status` enum('online','offline','unknown') DEFAULT 'unknown',
  `latency_ms` float DEFAULT 0,
  `wan_ip` varchar(45) DEFAULT NULL,
  `lan_ip` varchar(45) DEFAULT NULL,
  `lan_gateway` varchar(45) DEFAULT NULL,
  `ipv6_address` varchar(45) DEFAULT NULL,
  `opnsense_version` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `firewall_agent_type` (`firewall_id`,`agent_type`),
  CONSTRAINT `firewall_agents_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_ai_settings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `auto_scan_enabled` tinyint(1) DEFAULT 0,
  `scan_frequency` enum('daily','weekly','monthly') DEFAULT 'weekly',
  `scan_type` enum('config_only','config_with_logs') DEFAULT 'config_only',
  `include_logs` tinyint(1) DEFAULT 0,
  `last_scan_at` datetime DEFAULT NULL,
  `next_scan_at` datetime DEFAULT NULL,
  `preferred_provider` varchar(50) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `firewall_id` (`firewall_id`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_next_scan` (`next_scan_at`),
  CONSTRAINT `firewall_ai_settings_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_block_counters` (
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) NOT NULL,
  `obj_key` varchar(64) NOT NULL,
  `raw_packets` bigint(20) unsigned NOT NULL DEFAULT 0,
  `raw_bytes` bigint(20) unsigned NOT NULL DEFAULT 0,
  `updated_at` datetime NOT NULL,
  PRIMARY KEY (`firewall_id`,`template_id`,`obj_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_block_daily` (
  `firewall_id` int(11) NOT NULL,
  `day` date NOT NULL,
  `template_id` int(11) NOT NULL,
  `obj_key` varchar(64) NOT NULL,
  `packets` bigint(20) unsigned NOT NULL DEFAULT 0,
  `bytes` bigint(20) unsigned NOT NULL DEFAULT 0,
  `log_hits` int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (`firewall_id`,`day`,`template_id`,`obj_key`),
  KEY `idx_block_daily_day` (`day`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_block_ports` (
  `firewall_id` int(11) NOT NULL,
  `day` date NOT NULL,
  `proto` varchar(8) NOT NULL,
  `port` smallint(5) unsigned NOT NULL,
  `template_id` int(11) NOT NULL,
  `obj_key` varchar(64) NOT NULL,
  `hits` int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (`firewall_id`,`day`,`proto`,`port`,`template_id`,`obj_key`),
  KEY `idx_block_ports_day` (`day`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_block_sources` (
  `firewall_id` int(11) NOT NULL,
  `day` date NOT NULL,
  `address` varchar(45) NOT NULL,
  `direction` enum('in','out') NOT NULL DEFAULT 'in',
  `template_id` int(11) NOT NULL,
  `obj_key` varchar(64) NOT NULL,
  `hits` int(10) unsigned NOT NULL DEFAULT 0,
  `last_seen_at` datetime NOT NULL,
  `country` char(2) DEFAULT NULL,
  PRIMARY KEY (`firewall_id`,`day`,`address`,`template_id`,`obj_key`),
  KEY `idx_block_sources_country` (`country`),
  KEY `idx_block_sources_day` (`day`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_carp` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `vhid` varchar(16) NOT NULL,
  `interface` varchar(64) DEFAULT NULL,
  `address` varchar(45) DEFAULT NULL,
  `state` varchar(16) DEFAULT NULL COMMENT 'MASTER, BACKUP, INIT',
  `advskew` int(11) DEFAULT NULL,
  `advbase` int(11) DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fw_vhid` (`firewall_id`,`vhid`),
  KEY `idx_state` (`state`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_certificates` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `refid` varchar(64) NOT NULL COMMENT 'OPNsense certificate reference id',
  `name` varchar(255) DEFAULT NULL,
  `issuer` varchar(255) DEFAULT NULL,
  `subject` varchar(255) DEFAULT NULL,
  `cert_type` varchar(32) DEFAULT NULL COMMENT 'server, user, ca',
  `not_before` datetime DEFAULT NULL,
  `not_after` datetime DEFAULT NULL,
  `days_remaining` int(11) DEFAULT NULL,
  `in_use` varchar(255) DEFAULT NULL COMMENT 'Where the certificate is referenced',
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fw_cert` (`firewall_id`,`refid`),
  KEY `idx_expiry` (`not_after`),
  KEY `idx_days` (`days_remaining`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Certificate METADATA only. No private key material is ever stored here.';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_commands` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `command` text NOT NULL,
  `command_type` varchar(50) DEFAULT 'shell',
  `description` varchar(255) DEFAULT NULL,
  `is_update_command` tinyint(1) DEFAULT 0,
  `status` enum('pending','sent','completed','failed','cancelled') DEFAULT 'pending',
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `sent_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `result` text DEFAULT NULL,
  `action` varchar(64) DEFAULT NULL COMMENT 'Structured action id, e.g. service_restart; NULL for raw shell',
  `parameters` text DEFAULT NULL COMMENT 'JSON parameters for the structured action, validated server-side',
  `is_raw` tinyint(1) NOT NULL DEFAULT 1 COMMENT '1 = free-form shell (privileged); 0 = structured action',
  `risk_level` enum('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  `queued_by_user_id` int(11) DEFAULT NULL,
  `queued_by_username` varchar(64) DEFAULT NULL COMMENT 'Denormalised so the audit trail survives user deletion',
  `queued_from_ip` varchar(45) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `firewall_id` (`firewall_id`),
  KEY `status` (`status`),
  KEY `idx_action` (`action`),
  KEY `idx_is_raw` (`is_raw`),
  KEY `idx_queued_by` (`queued_by_user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_dns_health` (
  `firewall_id` int(11) NOT NULL,
  `ok` tinyint(1) NOT NULL DEFAULT 0,
  `response_ms` int(11) DEFAULT NULL,
  `checks` text DEFAULT NULL,
  `failing_since` datetime DEFAULT NULL,
  `checked_at` datetime NOT NULL,
  PRIMARY KEY (`firewall_id`),
  CONSTRAINT `fk_dns_health_fw` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_gateway_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `gateway_name` varchar(64) NOT NULL,
  `from_status` varchar(32) DEFAULT NULL,
  `to_status` varchar(32) DEFAULT NULL,
  `latency_ms` decimal(8,2) DEFAULT NULL,
  `loss_percent` decimal(5,2) DEFAULT NULL,
  `occurred_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_fw_time` (`firewall_id`,`occurred_at`),
  KEY `idx_gateway` (`firewall_id`,`gateway_name`),
  KEY `idx_occurred_at` (`occurred_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_gateways` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `name` varchar(64) NOT NULL,
  `interface` varchar(64) DEFAULT NULL,
  `address` varchar(45) DEFAULT NULL,
  `monitor` varchar(45) DEFAULT NULL,
  `status` varchar(32) DEFAULT NULL COMMENT 'none/online, down, loss, delay, force_down',
  `latency_ms` decimal(8,2) DEFAULT NULL,
  `stddev_ms` decimal(8,2) DEFAULT NULL,
  `loss_percent` decimal(5,2) DEFAULT NULL,
  `is_default` tinyint(1) NOT NULL DEFAULT 0,
  `gateway_group` varchar(64) DEFAULT NULL,
  `priority` int(11) DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fw_gateway` (`firewall_id`,`name`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_group_members` (
  `group_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `added_by` int(11) DEFAULT NULL,
  `added_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`group_id`,`firewall_id`),
  KEY `idx_fw_group_member_fw` (`firewall_id`),
  CONSTRAINT `fk_fw_group_member_fw` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_fw_group_member_group` FOREIGN KEY (`group_id`) REFERENCES `firewall_groups` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_groups` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `description` varchar(255) NOT NULL DEFAULT '',
  `customer_id` int(11) DEFAULT NULL COMMENT 'Customer group when set (members must belong to it), fleet-wide group when NULL',
  `created_by` int(11) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fw_group_name` (`customer_id`,`name`),
  KEY `idx_fw_group_customer` (`customer_id`),
  CONSTRAINT `fk_fw_group_customer` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_latency` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `latency_ms` float NOT NULL,
  `measured_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_firewall_time` (`firewall_id`,`measured_at`),
  KEY `idx_measured_at` (`measured_at`),
  CONSTRAINT `firewall_latency_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_lifecycle` (
  `firewall_id` int(11) NOT NULL,
  `vendor` varchar(80) DEFAULT NULL,
  `model` varchar(120) DEFAULT NULL,
  `serial_ref` varchar(120) DEFAULT NULL,
  `state_table_max` int(11) DEFAULT NULL COMMENT 'Configured pf state limit, for the state table forecast',
  `vpn_tunnel_max` int(11) DEFAULT NULL COMMENT 'Tunnels the hardware or licence is sized for',
  `notes` text DEFAULT NULL,
  `updated_by` varchar(64) DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_package_updates` (
  `firewall_id` int(11) NOT NULL,
  `name` varchar(80) NOT NULL,
  `current_version` varchar(40) NOT NULL DEFAULT '',
  `new_version` varchar(40) NOT NULL DEFAULT '',
  `checked_at` datetime NOT NULL,
  PRIMARY KEY (`firewall_id`,`name`),
  CONSTRAINT `fk_pkg_updates_fw` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_route_tables` (
  `firewall_id` int(11) NOT NULL,
  `collected_at` datetime NOT NULL,
  `received_at` datetime NOT NULL,
  `source` varchar(16) NOT NULL,
  `table_hash` char(64) DEFAULT NULL,
  `total_reported` int(11) NOT NULL DEFAULT 0,
  `stored_count` int(11) NOT NULL DEFAULT 0,
  `truncated` tinyint(1) NOT NULL DEFAULT 0,
  `rejected_count` int(11) NOT NULL DEFAULT 0,
  `routes` mediumtext NOT NULL,
  PRIMARY KEY (`firewall_id`),
  CONSTRAINT `fk_route_tables_fw` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_services` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `name` varchar(64) NOT NULL,
  `description` varchar(128) DEFAULT NULL,
  `running` tinyint(1) NOT NULL DEFAULT 0,
  `enabled` tinyint(1) NOT NULL DEFAULT 0,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fw_service` (`firewall_id`,`name`),
  KEY `idx_running` (`running`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Only services the agent reported as present on that firewall';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_speedtest` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `download_mbps` float NOT NULL,
  `upload_mbps` float NOT NULL,
  `ping_ms` float DEFAULT NULL,
  `server_location` varchar(255) DEFAULT NULL,
  `test_date` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_firewall_time` (`firewall_id`,`test_date`),
  CONSTRAINT `firewall_speedtest_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_speedtest_sites` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `engine` varchar(16) NOT NULL DEFAULT 'ookla',
  `server_id` int(11) NOT NULL,
  `name` varchar(80) NOT NULL DEFAULT '',
  `location` varchar(80) NOT NULL DEFAULT '',
  `country` varchar(40) NOT NULL DEFAULT '',
  `host` varchar(120) NOT NULL DEFAULT '',
  `selected` tinyint(1) NOT NULL DEFAULT 0,
  `discovered_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_used_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fw_site` (`firewall_id`,`engine`,`server_id`),
  KEY `idx_fw_selected` (`firewall_id`,`selected`),
  CONSTRAINT `fk_speedtest_sites_fw` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_ssh_keys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `key_type` varchar(50) NOT NULL DEFAULT 'RSA',
  `fingerprint` varchar(255) NOT NULL,
  `key_bits` int(11) DEFAULT 4096,
  `created_at` datetime NOT NULL,
  `last_used_at` datetime DEFAULT NULL,
  `is_active` tinyint(1) DEFAULT 1,
  `created_by` varchar(255) DEFAULT NULL,
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_firewall_id` (`firewall_id`),
  KEY `idx_is_active` (`is_active`),
  CONSTRAINT `firewall_ssh_keys_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_system_stats` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `recorded_at` datetime NOT NULL DEFAULT current_timestamp(),
  `cpu_load_1min` decimal(5,2) DEFAULT NULL,
  `cpu_load_5min` decimal(5,2) DEFAULT NULL,
  `cpu_load_15min` decimal(5,2) DEFAULT NULL,
  `memory_total_mb` int(11) DEFAULT NULL,
  `memory_used_mb` int(11) DEFAULT NULL,
  `memory_percent` decimal(5,2) DEFAULT NULL,
  `disk_total_gb` int(11) DEFAULT NULL,
  `disk_used_gb` int(11) DEFAULT NULL,
  `disk_percent` decimal(5,2) DEFAULT NULL,
  `cpu_percent` decimal(5,1) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_time` (`firewall_id`,`recorded_at`),
  KEY `idx_recorded_at` (`recorded_at`),
  CONSTRAINT `firewall_system_stats_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_tags` (
  `firewall_id` int(11) NOT NULL,
  `tag_id` int(11) NOT NULL,
  PRIMARY KEY (`firewall_id`,`tag_id`),
  KEY `tag_id` (`tag_id`),
  CONSTRAINT `firewall_tags_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE,
  CONSTRAINT `firewall_tags_ibfk_2` FOREIGN KEY (`tag_id`) REFERENCES `tags` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_traffic_stats` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `recorded_at` timestamp NULL DEFAULT current_timestamp(),
  `wan_interface` varchar(20) NOT NULL,
  `bytes_in` bigint(20) unsigned NOT NULL DEFAULT 0,
  `bytes_out` bigint(20) unsigned NOT NULL DEFAULT 0,
  `packets_in` bigint(20) unsigned NOT NULL DEFAULT 0,
  `packets_out` bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_time` (`firewall_id`,`recorded_at`),
  KEY `idx_recorded_at` (`recorded_at`),
  CONSTRAINT `firewall_traffic_stats_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='WAN interface traffic statistics';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_updaters` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `updater_version` varchar(20) NOT NULL,
  `last_checkin` timestamp NULL DEFAULT NULL,
  `status` enum('active','inactive','error') DEFAULT 'inactive',
  `last_update_result` varchar(50) DEFAULT NULL,
  `last_update_message` text DEFAULT NULL,
  `last_update_time` timestamp NULL DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `idx_firewall_updater` (`firewall_id`),
  KEY `idx_last_checkin` (`last_checkin`),
  KEY `idx_status` (`status`),
  CONSTRAINT `firewall_updaters_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_vpn_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `vpn_type` varchar(16) NOT NULL,
  `name` varchar(128) NOT NULL,
  `from_status` varchar(32) DEFAULT NULL,
  `to_status` varchar(32) DEFAULT NULL,
  `occurred_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_fw_time` (`firewall_id`,`occurred_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_vpn_tunnels` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `vpn_type` enum('wireguard','openvpn','ipsec') NOT NULL,
  `name` varchar(128) NOT NULL,
  `peer` varchar(255) DEFAULT NULL COMMENT 'Peer name or public key fingerprint, never a private key',
  `endpoint` varchar(255) DEFAULT NULL,
  `status` varchar(32) DEFAULT NULL COMMENT 'up, down, connecting, disabled',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `latest_handshake` timestamp NULL DEFAULT NULL COMMENT 'WireGuard',
  `connected_since` timestamp NULL DEFAULT NULL,
  `rx_bytes` bigint(20) DEFAULT NULL,
  `tx_bytes` bigint(20) DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fw_vpn` (`firewall_id`,`vpn_type`,`name`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_vulnerable_packages` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `package` varchar(80) NOT NULL,
  `version` varchar(60) NOT NULL DEFAULT '',
  `advisory_key` varchar(64) NOT NULL,
  `advisory_id` varchar(64) DEFAULT NULL,
  `description` varchar(300) NOT NULL DEFAULT '',
  `cves` varchar(600) NOT NULL DEFAULT '',
  `url` varchar(300) DEFAULT NULL,
  `affected` varchar(300) NOT NULL DEFAULT '',
  `first_seen_at` datetime NOT NULL,
  `checked_at` datetime NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_fw_pkg_adv` (`firewall_id`,`package`,`advisory_key`),
  CONSTRAINT `fk_vuln_pkgs_fw` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_wan_interfaces` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `interface_name` varchar(50) NOT NULL,
  `status` varchar(20) DEFAULT NULL COMMENT 'up, down, no_carrier',
  `ip_address` varchar(50) DEFAULT NULL,
  `netmask` varchar(50) DEFAULT NULL,
  `gateway` varchar(50) DEFAULT NULL,
  `media` varchar(100) DEFAULT NULL COMMENT 'Interface speed/type',
  `rx_packets` bigint(20) DEFAULT 0,
  `rx_errors` bigint(20) DEFAULT 0,
  `rx_bytes` bigint(20) DEFAULT 0,
  `tx_packets` bigint(20) DEFAULT 0,
  `tx_errors` bigint(20) DEFAULT 0,
  `tx_bytes` bigint(20) DEFAULT 0,
  `last_updated` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_firewall_interface` (`firewall_id`,`interface_name`),
  KEY `idx_firewall_id` (`firewall_id`),
  KEY `idx_interface_name` (`interface_name`),
  KEY `idx_status` (`status`),
  KEY `idx_last_updated` (`last_updated`),
  CONSTRAINT `firewall_wan_interfaces_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Tracks individual WAN interface statistics per firewall';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewall_wan_ip_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `old_ip` varchar(45) DEFAULT NULL,
  `new_ip` varchar(45) NOT NULL,
  `observed_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_wanip_fw` (`firewall_id`,`observed_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `firewalls` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `hostname` varchar(128) NOT NULL,
  `hardware_id` varchar(64) DEFAULT NULL,
  `ip_address` varchar(45) NOT NULL,
  `external_hostname` varchar(255) DEFAULT NULL,
  `external_port` int(11) DEFAULT 443,
  `reverse_proxy_url` varchar(255) DEFAULT NULL,
  `status` varchar(32) DEFAULT NULL,
  `enrolled_at` timestamp NULL DEFAULT current_timestamp(),
  `customer_name` varchar(128) DEFAULT NULL,
  `customer_group` varchar(128) DEFAULT NULL,
  `notes` text DEFAULT NULL,
  `latitude` decimal(10,8) DEFAULT NULL,
  `longitude` decimal(11,8) DEFAULT NULL,
  `wan_ip` varchar(45) DEFAULT NULL,
  `ipv6_address` varchar(45) DEFAULT NULL,
  `version` text DEFAULT NULL,
  `agent_version` varchar(100) DEFAULT NULL,
  `last_checkin` timestamp NULL DEFAULT NULL,
  `checkin_interval` int(11) DEFAULT 180,
  `updates_available` tinyint(1) DEFAULT 0,
  `reboot_required` tinyint(1) DEFAULT 0,
  `last_update_check` timestamp NULL DEFAULT NULL,
  `current_version` text DEFAULT NULL,
  `available_version` text DEFAULT NULL,
  `api_key` text DEFAULT NULL,
  `ssh_private_key` text DEFAULT NULL,
  `ssh_public_key` text DEFAULT NULL,
  `ssh_tunnel_port` int(11) DEFAULT NULL,
  `web_port` int(11) DEFAULT 443,
  `api_secret` text DEFAULT NULL,
  `proxy_port` int(11) DEFAULT NULL,
  `proxy_enabled` tinyint(1) DEFAULT 0,
  `tunnel_active` tinyint(1) DEFAULT 0,
  `tunnel_client_ip` varchar(45) DEFAULT NULL,
  `tunnel_type` varchar(20) DEFAULT 'request_queue',
  `tunnel_port` int(11) DEFAULT NULL,
  `tunnel_established` datetime DEFAULT NULL,
  `uuid` varchar(36) DEFAULT NULL,
  `lan_ip` varchar(45) DEFAULT NULL,
  `opnsense_version` text DEFAULT NULL,
  `uptime` varchar(100) DEFAULT NULL,
  `update_requested` tinyint(1) DEFAULT 0,
  `agent_cleanup_requested` tinyint(1) DEFAULT 0,
  `update_requested_at` timestamp NULL DEFAULT NULL,
  `update_type` enum('full','firmware','packages') DEFAULT 'full',
  `update_started_at` timestamp NULL DEFAULT NULL,
  `update_completed_at` timestamp NULL DEFAULT NULL,
  `alerts_enabled` tinyint(1) DEFAULT 1 COMMENT 'Enable alerts for this firewall',
  `offline_alert_threshold` int(11) DEFAULT 300 COMMENT 'Seconds before offline alert (default 5 min)',
  `wan_netmask` varchar(45) DEFAULT NULL,
  `wan_gateway` varchar(45) DEFAULT NULL,
  `wan_dns_primary` varchar(45) DEFAULT NULL,
  `wan_dns_secondary` varchar(45) DEFAULT NULL,
  `lan_netmask` varchar(45) DEFAULT NULL,
  `lan_network` varchar(45) DEFAULT NULL,
  `network_config_updated` timestamp NULL DEFAULT NULL,
  `wake_agent` tinyint(1) DEFAULT 0 COMMENT 'Flag to wake agent for immediate checkin',
  `wake_requested_at` datetime DEFAULT NULL COMMENT 'When wake was requested',
  `force_agent_upgrade` tinyint(1) DEFAULT 0,
  `secure_outbound_lockdown` tinyint(1) DEFAULT 0,
  `track_change_requested` tinyint(1) DEFAULT 0,
  `track_change_requested_at` datetime DEFAULT NULL,
  `track_change_target` varchar(20) DEFAULT NULL,
  `track_change_status` varchar(50) DEFAULT NULL,
  `allowed_webgui_ips` text DEFAULT NULL,
  `ssl_cert_fix_needed` tinyint(1) DEFAULT 0,
  `scheduled_speedtest_time` time DEFAULT NULL,
  `last_speedtest_date` date DEFAULT NULL,
  `onboarded` tinyint(1) DEFAULT 0,
  `onboard_started_at` datetime DEFAULT NULL,
  `onboarded_at` datetime DEFAULT NULL,
  `force_speedtest_next_checkin` tinyint(1) DEFAULT 0,
  `wan_interfaces` varchar(255) DEFAULT NULL COMMENT 'Comma-separated list of WAN interface names',
  `wan_groups` varchar(255) DEFAULT NULL COMMENT 'Comma-separated list of WAN gateway groups',
  `wan_interface_stats` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL COMMENT 'JSON array of WAN interface statistics' CHECK (json_valid(`wan_interface_stats`)),
  `speedtest_interval_hours` int(11) DEFAULT 4,
  `api_key_issued_at` timestamp NULL DEFAULT NULL COMMENT 'When the server last provisioned an API key to this agent',
  `api_key_confirmed` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 once the agent has successfully presented its API key; auth then fails closed',
  `agent_signing_supported` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 once the agent has sent a valid HMAC-signed request',
  `agent_last_signed_at` timestamp NULL DEFAULT NULL,
  `agent_auth_failures` int(11) NOT NULL DEFAULT 0 COMMENT 'Consecutive failed agent authentication attempts; reset on success',
  `agent_last_auth_failure_at` timestamp NULL DEFAULT NULL,
  `agent_clock_skew_seconds` int(11) DEFAULT NULL COMMENT 'Last observed difference between agent and server clocks',
  `last_backup_at` timestamp NULL DEFAULT NULL,
  `last_backup_status` varchar(32) DEFAULT NULL,
  `last_backup_error` varchar(255) DEFAULT NULL,
  `agent_api_key` text DEFAULT NULL COMMENT 'OPNManager agent bearer credential (encrypted at rest)',
  `agent_api_secret` text DEFAULT NULL COMMENT 'OPNManager agent HMAC signing secret (encrypted at rest)',
  `customer_id` int(11) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `carp_enabled` tinyint(1) NOT NULL DEFAULT 0,
  `carp_state` varchar(16) DEFAULT NULL COMMENT 'Overall MASTER/BACKUP for the node',
  `carp_peer_host` varchar(255) DEFAULT NULL,
  `carp_sync_status` varchar(32) DEFAULT NULL,
  `ha_peer_firewall_id` int(11) DEFAULT NULL COMMENT 'Resolved HA partner, used to avoid updating both members at once',
  `update_ring` enum('canary','pilot','production') NOT NULL DEFAULT 'production' COMMENT 'Rollout ring. Not a customer tier.',
  `last_update_result` varchar(32) DEFAULT NULL,
  `last_update_error` varchar(255) DEFAULT NULL,
  `last_update_attempt_at` timestamp NULL DEFAULT NULL,
  `agent_rollout_pilot` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Receives agent releases at rollout stage pilot',
  `platform_family` varchar(16) DEFAULT NULL COMMENT 'opnsense | pfsense | NULL (unknown)',
  `platform_edition` varchar(16) DEFAULT NULL COMMENT 'community | plus | business | unknown (pfSense); NULL for OPNsense',
  `platform_os_version` varchar(64) DEFAULT NULL COMMENT 'Product version as the platform reports it, e.g. 26.7.8 or 2.8.1-RELEASE',
  `platform_base_version` varchar(64) DEFAULT NULL COMMENT 'FreeBSD release. Recorded, never used on its own to identify the product',
  `platform_config_version` varchar(16) DEFAULT NULL COMMENT 'config.xml <version> schema revision',
  `platform_packages` text DEFAULT NULL COMMENT 'JSON list of relevant installed packages',
  `platform_probe` text DEFAULT NULL COMMENT 'JSON tool/mechanism probe results from the agent',
  `platform_detection_source` varchar(64) DEFAULT NULL,
  `platform_detection_confidence` varchar(8) DEFAULT NULL COMMENT 'high | medium | low',
  `platform_detection_conflict` varchar(255) DEFAULT NULL COMMENT 'Set when evidence sources disagree; forces read-only',
  `platform_verified_at` timestamp NULL DEFAULT NULL,
  `agent_flavor` varchar(32) DEFAULT NULL COMMENT 'opnsense-plugin | pfsense-agent',
  `speedtest_server` varchar(255) DEFAULT NULL COMMENT 'Comma-separated iperf3 host[:port] list for this firewall; NULL = global setting',
  `speedtest_streams` smallint(6) DEFAULT NULL COMMENT 'Parallel streams for this firewall; NULL = global setting',
  `wan_link_down_mbps` int(11) DEFAULT NULL COMMENT 'Provisioned downstream, for showing results as a share of the circuit',
  `wan_link_up_mbps` int(11) DEFAULT NULL COMMENT 'Provisioned upstream',
  `speedtest_engine` varchar(16) DEFAULT NULL COMMENT 'iperf3 (default, NULL) or ookla',
  `speedtest_ookla_server_id` int(11) DEFAULT NULL COMMENT 'Ookla server id; NULL lets the CLI pick the nearest',
  `agent_auth_legacy_until` datetime DEFAULT NULL COMMENT 'Unsigned agent requests accepted for this firewall until this time, whatever the fleet mode',
  `agent_auth_legacy_reason` varchar(255) DEFAULT NULL,
  `agent_auth_legacy_set_by` varchar(100) DEFAULT NULL,
  `agent_api_key_pending` text DEFAULT NULL COMMENT 'Rotated bearer credential awaiting adoption (encrypted at rest)',
  `agent_api_secret_pending` text DEFAULT NULL COMMENT 'Rotated signing secret awaiting adoption (encrypted at rest)',
  `agent_credentials_rotation_requested_at` datetime DEFAULT NULL,
  `agent_credentials_rotated_at` datetime DEFAULT NULL,
  `location_source` varchar(16) DEFAULT NULL COMMENT 'manual | site | customer | geoip',
  `location_label` varchar(255) DEFAULT NULL COMMENT 'Where the location came from (address found, or "set manually")',
  `block_telemetry_at` datetime DEFAULT NULL,
  `cpu_percent` decimal(5,1) DEFAULT NULL,
  `cpu_cores` smallint(6) DEFAULT NULL,
  `cpu_at` datetime DEFAULT NULL,
  `packages_checked_at` datetime DEFAULT NULL,
  `vulns_checked_at` datetime DEFAULT NULL,
  `window_auto_update` tinyint(1) DEFAULT NULL COMMENT 'NULL = inherit from the site, then the customer',
  `window_auto_reboot` tinyint(1) DEFAULT NULL COMMENT 'NULL = inherit from the site, then the customer',
  `agent_disabled_at` datetime DEFAULT NULL COMMENT 'Agent requests are refused (offboarding); NULL = enabled',
  `agent_disabled_reason` varchar(255) DEFAULT NULL,
  `upstream_provider` varchar(100) DEFAULT NULL COMMENT 'Staff-entered WAN provider label; groups one upstream outage across sites of one customer (display only)',
  PRIMARY KEY (`id`),
  UNIQUE KEY `hardware_id` (`hardware_id`),
  UNIQUE KEY `uuid` (`uuid`),
  KEY `idx_wake_agent` (`wake_agent`,`wake_requested_at`),
  KEY `idx_wan_interfaces` (`wan_interfaces`),
  KEY `idx_customer_id` (`customer_id`),
  KEY `idx_site_id` (`site_id`),
  KEY `idx_carp_state` (`carp_state`),
  KEY `idx_ha_peer` (`ha_peer_firewall_id`),
  KEY `idx_update_ring` (`update_ring`),
  KEY `idx_platform_family` (`platform_family`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `geocode_cache` (
  `address_hash` char(64) NOT NULL COMMENT 'sha256 of the normalised, lower-cased address',
  `latitude` decimal(10,7) DEFAULT NULL,
  `longitude` decimal(10,7) DEFAULT NULL,
  `display_name` varchar(255) DEFAULT NULL,
  `status` enum('ok','not_found','error') NOT NULL,
  `looked_up_at` datetime NOT NULL,
  PRIMARY KEY (`address_hash`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `geoip_blocks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `country_code` char(2) NOT NULL,
  `country_name` varchar(100) NOT NULL,
  `action` enum('block','allow') DEFAULT 'block',
  `enabled` tinyint(1) DEFAULT 1,
  `description` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_country` (`country_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `global_settings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `setting_key` varchar(100) NOT NULL,
  `setting_value` text DEFAULT NULL,
  `description` varchar(255) DEFAULT NULL,
  `created_at` datetime DEFAULT current_timestamp(),
  `updated_at` datetime DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `setting_key` (`setting_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `installation_posture_exceptions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `check_id` varchar(64) NOT NULL,
  `scope` varchar(64) NOT NULL DEFAULT 'installation',
  `reason` varchar(500) NOT NULL,
  `owner` varchar(64) NOT NULL,
  `expires_at` datetime NOT NULL,
  `created_by` varchar(64) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  `revoke_reason` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_ipe_check` (`check_id`,`scope`),
  KEY `idx_ipe_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_deliveries` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `event_row_id` bigint(20) NOT NULL,
  `event_id` char(36) NOT NULL,
  `event_type` varchar(64) NOT NULL,
  `destination_id` int(11) NOT NULL,
  `route_id` int(11) DEFAULT NULL,
  `idempotency_key` char(64) NOT NULL,
  `action` varchar(24) NOT NULL DEFAULT 'notify',
  `status` enum('pending','leased','sending','retry','succeeded','dead','needs_reconciliation','suppressed','cancelled') NOT NULL DEFAULT 'pending',
  `suppress_reason` varchar(128) DEFAULT NULL,
  `attempts` int(11) NOT NULL DEFAULT 0,
  `rate_limit_hits` int(11) NOT NULL DEFAULT 0,
  `max_attempts` int(11) NOT NULL DEFAULT 6,
  `next_attempt_at` datetime NOT NULL,
  `lease_until` datetime DEFAULT NULL,
  `lease_token` char(32) DEFAULT NULL,
  `last_http_status` int(11) DEFAULT NULL,
  `last_error` varchar(500) DEFAULT NULL COMMENT 'Redacted',
  `resolved_ip` varchar(45) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `firewall_id` int(11) DEFAULT NULL,
  `incident_id` bigint(20) DEFAULT NULL,
  `severity` varchar(16) DEFAULT NULL,
  `is_test` tinyint(1) NOT NULL DEFAULT 0,
  `replay_count` int(11) NOT NULL DEFAULT 0,
  `replay_of` bigint(20) DEFAULT NULL,
  `delivered_at` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_idem` (`destination_id`,`idempotency_key`),
  KEY `idx_due` (`status`,`next_attempt_at`),
  KEY `idx_dest_status` (`destination_id`,`status`),
  KEY `idx_incident_dest` (`incident_id`,`destination_id`),
  KEY `idx_customer` (`customer_id`),
  KEY `idx_event` (`event_row_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_delivery_attempts` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `delivery_id` bigint(20) NOT NULL,
  `attempt_no` int(11) NOT NULL,
  `started_at` datetime NOT NULL,
  `duration_ms` int(11) DEFAULT NULL,
  `outcome` varchar(24) NOT NULL,
  `http_status` int(11) DEFAULT NULL,
  `resolved_ip` varchar(45) DEFAULT NULL,
  `error` varchar(500) DEFAULT NULL COMMENT 'Redacted',
  PRIMARY KEY (`id`),
  KEY `idx_delivery` (`delivery_id`,`attempt_no`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_destinations` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `type` enum('email','webhook','slack','teams','ticket_webhook','agit8or_connect','m0nitor') NOT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `customer_id` int(11) DEFAULT NULL COMMENT 'NULL = global; scoped staff see only their customers',
  `config_json` text DEFAULT NULL COMMENT 'Non-secret settings (JSON)',
  `secrets_enc` text DEFAULT NULL COMMENT 'Secrets (JSON) encrypted with opnmgr_encrypt: url, signing/auth/inbound secrets',
  `allow_internal` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Permit private/loopback targets (internal helpdesks)',
  `ip_change_policy` enum('warn','block') NOT NULL DEFAULT 'warn',
  `concurrency_limit` int(11) NOT NULL DEFAULT 2,
  `max_attempts` int(11) NOT NULL DEFAULT 6,
  `timeout_seconds` int(11) NOT NULL DEFAULT 10,
  `on_resolve` enum('resolve','comment','none') NOT NULL DEFAULT 'resolve',
  `on_recurrence` enum('reopen','new_ticket') NOT NULL DEFAULT 'new_ticket',
  `reopen_window_minutes` int(11) NOT NULL DEFAULT 1440,
  `on_external_close` enum('note','reopen_ticket') NOT NULL DEFAULT 'note',
  `inbound_ack_enabled` tinyint(1) NOT NULL DEFAULT 0,
  `inbound_comment_enabled` tinyint(1) NOT NULL DEFAULT 0,
  `inbound_assign_enabled` tinyint(1) NOT NULL DEFAULT 0,
  `last_ip` varchar(45) DEFAULT NULL,
  `last_ip_changed_at` datetime DEFAULT NULL,
  `ip_change_pending` tinyint(1) NOT NULL DEFAULT 0,
  `paused_until` datetime DEFAULT NULL COMMENT 'Set from Retry-After on a 429',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_name` (`name`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_escalations` (
  `route_id` int(11) NOT NULL,
  `incident_id` bigint(20) NOT NULL,
  `fired_at` datetime NOT NULL,
  PRIMARY KEY (`route_id`,`incident_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `event_id` char(36) NOT NULL,
  `event_type` varchar(64) NOT NULL,
  `event_version` int(11) NOT NULL DEFAULT 1,
  `dedupe_key` varchar(191) DEFAULT NULL,
  `occurred_at` datetime NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `firewall_id` int(11) DEFAULT NULL,
  `incident_id` bigint(20) DEFAULT NULL,
  `severity` varchar(16) DEFAULT NULL,
  `origin_kind` varchar(16) NOT NULL DEFAULT 'local',
  `origin_destination_id` int(11) DEFAULT NULL COMMENT 'Destination that caused this event (inbound sync); never delivered back to it',
  `forced_route_id` int(11) DEFAULT NULL COMMENT 'Escalation events go only to their route',
  `correlation_id` varchar(64) DEFAULT NULL,
  `envelope_json` mediumtext NOT NULL,
  `status` enum('pending','routed','failed') NOT NULL DEFAULT 'pending',
  `routed_at` datetime DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_event_id` (`event_id`),
  UNIQUE KEY `uniq_dedupe` (`dedupe_key`),
  KEY `idx_status` (`status`,`id`),
  KEY `idx_incident` (`incident_id`),
  KEY `idx_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_inbound_log` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `destination_id` int(11) DEFAULT NULL,
  `received_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `remote_ip` varchar(45) DEFAULT NULL,
  `result` varchar(32) NOT NULL,
  `action` varchar(32) DEFAULT NULL,
  `external_id` varchar(191) DEFAULT NULL,
  `incident_id` bigint(20) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `detail` varchar(300) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_dest` (`destination_id`,`received_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_inbound_nonces` (
  `destination_id` int(11) NOT NULL,
  `nonce_hash` char(64) NOT NULL,
  `seen_at` datetime NOT NULL,
  PRIMARY KEY (`destination_id`,`nonce_hash`),
  KEY `idx_seen` (`seen_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_routes` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `destination_id` int(11) NOT NULL,
  `event_types` varchar(255) NOT NULL DEFAULT '' COMMENT 'csv; empty = all',
  `customer_id` int(11) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `severities` varchar(64) NOT NULL DEFAULT '' COMMENT 'csv; empty = all',
  `incident_types` varchar(500) NOT NULL DEFAULT '' COMMENT 'csv of alert types; empty = all',
  `tag_ids` varchar(255) NOT NULL DEFAULT '' COMMENT 'csv; any-of; empty = all',
  `schedule_json` text DEFAULT NULL COMMENT '{"timezone","days":[1-7],"start":"HH:MM","end":"HH:MM"}',
  `schedule_outside` enum('skip','defer') NOT NULL DEFAULT 'skip',
  `escalate_after_minutes` int(11) DEFAULT NULL COMMENT 'Set = escalation route: fires only if still unacknowledged after N minutes',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_destination` (`destination_id`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `integration_ticket_links` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `destination_id` int(11) NOT NULL,
  `incident_id` bigint(20) NOT NULL,
  `active_key` varchar(40) DEFAULT NULL COMMENT 'dest:incident while the link is live; NULL once closed (UNIQUE)',
  `link_state` enum('creating','active','needs_reconciliation','closed','abandoned') NOT NULL DEFAULT 'creating',
  `outcome_unknown` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'A create was attempted and its result is unknown',
  `create_idempotency_key` char(64) DEFAULT NULL,
  `create_attempted_at` datetime DEFAULT NULL,
  `external_id` varchar(191) DEFAULT NULL,
  `external_url` varchar(500) DEFAULT NULL,
  `ticket_state` enum('unknown','open','acknowledged','closed') NOT NULL DEFAULT 'unknown',
  `incident_state` varchar(16) DEFAULT NULL COMMENT 'Observed local incident state at last sync',
  `closed_while_incident_active` tinyint(1) NOT NULL DEFAULT 0,
  `external_assignee` varchar(128) DEFAULT NULL,
  `reopened_from_link_id` bigint(20) DEFAULT NULL,
  `last_auto_reopen_at` datetime DEFAULT NULL,
  `last_synced_at` datetime DEFAULT NULL,
  `last_inbound_at` datetime DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `firewall_id` int(11) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_active` (`active_key`),
  KEY `idx_incident` (`incident_id`),
  KEY `idx_external` (`destination_id`,`external_id`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `ip_reputation` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) NOT NULL,
  `reputation_score` int(11) DEFAULT 0,
  `threat_count` int(11) DEFAULT 0,
  `blocked_count` int(11) DEFAULT 0,
  `countries` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`countries`)),
  `categories` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`categories`)),
  `is_blacklisted` tinyint(1) DEFAULT 0,
  `first_seen` timestamp NULL DEFAULT current_timestamp(),
  `last_seen` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `notes` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `ip_address` (`ip_address`),
  KEY `idx_ip_address` (`ip_address`),
  KEY `idx_reputation_score` (`reputation_score`),
  KEY `idx_is_blacklisted` (`is_blacklisted`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `lifecycle_catalog` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `kind` enum('firmware_eol','hardware_eol') NOT NULL,
  `platform_family` varchar(16) DEFAULT NULL COMMENT 'opnsense | pfsense; firmware entries',
  `version_prefix` varchar(32) DEFAULT NULL COMMENT 'Firmware series, e.g. 25.1 (matches 25.1 and 25.1.x)',
  `model` varchar(120) DEFAULT NULL COMMENT 'Hardware model; hardware entries',
  `ends_on` date NOT NULL,
  `source_ref` varchar(255) NOT NULL,
  `source_date` date NOT NULL,
  `entered_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_lc_kind` (`kind`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `lifecycle_dates` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `kind` enum('support','license','warranty','firmware_eol','hardware_eol') NOT NULL,
  `ends_on` date NOT NULL,
  `source_ref` varchar(255) NOT NULL COMMENT 'Where the date comes from: contract, invoice, vendor document title or URL',
  `source_date` date NOT NULL COMMENT 'When that source was checked',
  `is_override` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Manual override: wins over a catalog entry',
  `note` varchar(255) DEFAULT NULL,
  `updated_by` varchar(64) DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_lifecycle_kind` (`firewall_id`,`kind`),
  KEY `idx_lifecycle_ends` (`ends_on`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `log_analysis_results` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `report_id` int(11) NOT NULL,
  `log_type` varchar(50) NOT NULL,
  `lines_analyzed` int(11) DEFAULT 0,
  `active_threats` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`active_threats`)),
  `suspicious_ips` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`suspicious_ips`)),
  `blocked_attempts` int(11) DEFAULT 0,
  `failed_auth_attempts` int(11) DEFAULT 0,
  `anomaly_score` int(11) DEFAULT 0,
  `threat_level` enum('none','low','medium','high','critical') DEFAULT 'none',
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_report_id` (`report_id`),
  KEY `idx_threat_level` (`threat_level`),
  KEY `idx_created_at` (`created_at`),
  CONSTRAINT `log_analysis_results_ibfk_1` FOREIGN KEY (`report_id`) REFERENCES `ai_scan_reports` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `log_processing_jobs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `job_type` enum('manual','scheduled','triggered') DEFAULT 'manual',
  `status` enum('pending','running','completed','failed') DEFAULT 'pending',
  `log_types` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`log_types`)),
  `lines_processed` int(11) DEFAULT 0,
  `threats_found` int(11) DEFAULT 0,
  `started_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `error_message` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_firewall_id` (`firewall_id`),
  KEY `idx_status` (`status`),
  KEY `idx_created_at` (`created_at`),
  CONSTRAINT `log_processing_jobs_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `login_attempts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `username` varchar(255) NOT NULL,
  `ip_address` varchar(45) NOT NULL,
  `failed_attempts` int(11) DEFAULT 1,
  `last_failed` datetime NOT NULL,
  `locked_until` datetime DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_attempt` (`username`,`ip_address`),
  KEY `idx_locked_until` (`locked_until`),
  KEY `idx_ip_address` (`ip_address`),
  KEY `idx_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `m0nitor_findings` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `destination_id` int(11) NOT NULL,
  `finding_id` bigint(20) NOT NULL COMMENT 'm0nitor alert id',
  `firewall_id` int(11) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `incident_id` bigint(20) DEFAULT NULL,
  `state` enum('open','resolved','unmatched','muted') NOT NULL,
  `rule` varchar(64) DEFAULT NULL,
  `asset` varchar(191) DEFAULT NULL,
  `severity` varchar(16) DEFAULT NULL COMMENT 'as m0nitor sent it',
  `confidence` varchar(16) DEFAULT NULL,
  `title` varchar(255) NOT NULL,
  `link` varchar(512) DEFAULT NULL,
  `match_reason` varchar(191) DEFAULT NULL,
  `first_received_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `last_received_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `resolved_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_dest_finding` (`destination_id`,`finding_id`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_dest_received` (`destination_id`,`last_received_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `m0nitor_firewall_links` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `destination_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `site_id` varchar(64) DEFAULT NULL COMMENT 'm0nitor site id, for the deep link (/netmon/?site=<id>)',
  `match_values` text DEFAULT NULL COMMENT 'one m0nitor asset value or CIDR per line',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_dest_fw` (`destination_id`,`firewall_id`),
  KEY `idx_firewall` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `maintenance_windows` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `scope` enum('firewall','site','customer') NOT NULL,
  `scope_id` int(11) NOT NULL COMMENT 'firewall_id, site_id or customer_id per scope',
  `starts_at` datetime NOT NULL,
  `ends_at` datetime NOT NULL,
  `reason` varchar(255) DEFAULT NULL,
  `status` enum('scheduled','active','completed','cancelled') NOT NULL DEFAULT 'scheduled',
  `suppress_alerts` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Data collection and health display continue regardless',
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_scope` (`scope`,`scope_id`),
  KEY `idx_window` (`starts_at`,`ends_at`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `manager_instance_lease` (
  `lease_name` varchar(32) NOT NULL,
  `holder_id` varchar(64) NOT NULL,
  `holder_host` varchar(128) NOT NULL DEFAULT '',
  `acquired_at` datetime NOT NULL,
  `renewed_at` datetime NOT NULL,
  `expires_at` datetime NOT NULL,
  PRIMARY KEY (`lease_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `offboarding_runs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `customer_id` int(11) NOT NULL COMMENT 'Kept after the customer row is gone, for the record',
  `customer_name` varchar(255) NOT NULL,
  `reason` varchar(500) NOT NULL,
  `status` enum('completed','partial') NOT NULL,
  `receipt_json` mediumtext NOT NULL COMMENT 'Every step and its result; no secrets',
  `run_by_user_id` int(11) DEFAULT NULL,
  `run_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_offb_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `onboarding_batches` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `source` enum('csv','inventory') NOT NULL,
  `content_sha256` char(64) NOT NULL,
  `filename` varchar(255) DEFAULT NULL COMMENT 'Label only; never used as a path',
  `status` enum('draft','applied','cancelled','rolled_back') NOT NULL DEFAULT 'draft',
  `row_count` int(11) NOT NULL DEFAULT 0,
  `blueprint_id` int(11) DEFAULT NULL,
  `summary_json` text DEFAULT NULL,
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `applied_at` datetime DEFAULT NULL,
  `applied_by` varchar(64) DEFAULT NULL,
  `cancelled_at` datetime DEFAULT NULL,
  `cancelled_by` varchar(64) DEFAULT NULL,
  `cancel_reason` varchar(255) DEFAULT NULL,
  `rolled_back_at` datetime DEFAULT NULL,
  `rolled_back_by` varchar(64) DEFAULT NULL,
  `rollback_json` mediumtext DEFAULT NULL COMMENT 'What the rollback undid and what it kept, with reasons',
  PRIMARY KEY (`id`),
  KEY `idx_ob_hash` (`content_sha256`),
  KEY `idx_ob_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `onboarding_blueprints` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `customer_id` int(11) DEFAULT NULL COMMENT 'NULL = usable for every customer (unrestricted staff only)',
  `description` varchar(255) NOT NULL DEFAULT '',
  `addressing` varchar(100) DEFAULT NULL COMMENT 'LAN subnet template, e.g. 10.20.{site_index}.0/24',
  `exceptions_json` text DEFAULT NULL COMMENT 'Service exceptions: [{name, protocol, port, source}]',
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_ob_blueprint` (`customer_id`,`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `onboarding_rows` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `batch_id` int(11) NOT NULL,
  `line_no` int(11) NOT NULL,
  `input_json` text NOT NULL COMMENT 'The validated input fields (no credential columns are ever accepted)',
  `customer_name` varchar(255) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `customer_created` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch created the customer',
  `site_name` varchar(255) DEFAULT NULL,
  `site_id` int(11) DEFAULT NULL,
  `site_created` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch created the site',
  `firewall_id` int(11) DEFAULT NULL,
  `identity` varchar(160) DEFAULT NULL COMMENT 'Durable identity used for deduplication (hw:, fw:, host:)',
  `group_id` int(11) DEFAULT NULL,
  `group_added` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch added the firewall to the group',
  `assignment_made` tinyint(1) NOT NULL DEFAULT 0 COMMENT '1 when this batch assigned the firewall',
  `previous_customer_id` int(11) DEFAULT NULL,
  `previous_site_id` int(11) DEFAULT NULL,
  `timezone` varchar(64) DEFAULT NULL,
  `lan_subnet` varchar(43) DEFAULT NULL,
  `circuit_json` text DEFAULT NULL,
  `status` enum('valid','invalid','duplicate','conflict','applied','unchanged','cancelled','rolled_back') NOT NULL DEFAULT 'valid',
  `messages_json` text DEFAULT NULL,
  `baseline_json` text DEFAULT NULL,
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_obr_batch` (`batch_id`),
  KEY `idx_obr_firewall` (`firewall_id`),
  KEY `idx_obr_customer` (`customer_id`),
  CONSTRAINT `fk_obr_batch` FOREIGN KEY (`batch_id`) REFERENCES `onboarding_batches` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `platform_validations` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `platform_family` varchar(16) NOT NULL,
  `platform_edition` varchar(16) NOT NULL DEFAULT '',
  `version_prefix` varchar(32) NOT NULL COMMENT 'Matched as a prefix of platform_os_version, e.g. 26.7',
  `capability` varchar(64) NOT NULL,
  `agent_version` varchar(32) DEFAULT NULL,
  `validated_at` datetime NOT NULL,
  `evidence` varchar(512) NOT NULL COMMENT 'What was run, on which device, with what result',
  `recorded_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_validation` (`platform_family`,`platform_edition`,`version_prefix`,`capability`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `platform_versions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `version` varchar(20) NOT NULL,
  `release_date` date NOT NULL,
  `status` enum('development','testing','released','deprecated') DEFAULT 'development',
  `description` text DEFAULT NULL,
  `changelog` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `version` (`version`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_assignments` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `template_id` int(11) NOT NULL,
  `revision_id` int(11) NOT NULL COMMENT 'Pinned published revision',
  `scope_type` enum('global','customer','site','firewall') NOT NULL,
  `scope_id` int(11) DEFAULT NULL COMMENT 'NULL for global',
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_scope` (`scope_type`,`scope_id`),
  KEY `idx_template` (`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_deployment_targets` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `deployment_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `order_index` int(11) NOT NULL DEFAULT 0 COMMENT 'Ring order, then hostname',
  `ring` varchar(16) DEFAULT NULL,
  `ha_role` enum('standalone','primary','secondary_verify') NOT NULL DEFAULT 'standalone',
  `status` enum('planned','blocked','stale','approved','pre_backup','applying','verifying','awaiting_peers','confirming','succeeded','failed','rolled_back','held','skipped','cancelled') NOT NULL DEFAULT 'planned',
  `approvable` tinyint(1) NOT NULL DEFAULT 0,
  `base_backup_id` int(11) DEFAULT NULL,
  `base_fingerprint` char(64) DEFAULT NULL COMMENT 'sha256 of the raw base config bytes',
  `plan_hash` char(64) DEFAULT NULL,
  `artifact_sha256` char(64) DEFAULT NULL COMMENT 'sha256 of the rendered full config; the file itself is re-rendered on fetch, never stored',
  `plan_json` mediumtext DEFAULT NULL COMMENT 'Sanitized semantic plan (no secrets)',
  `change_count` int(11) NOT NULL DEFAULT 0,
  `blockers` text DEFAULT NULL COMMENT 'JSON list of reasons the plan cannot be approved',
  `approval_hash` char(64) DEFAULT NULL,
  `approved_plan_hash` char(64) DEFAULT NULL,
  `approved_fingerprint` char(64) DEFAULT NULL,
  `approved_by` varchar(64) DEFAULT NULL,
  `approved_at` datetime DEFAULT NULL,
  `pre_backup_id` int(11) DEFAULT NULL,
  `verify_backup_id` int(11) DEFAULT NULL,
  `apply_command_id` int(11) DEFAULT NULL,
  `confirm_command_id` int(11) DEFAULT NULL,
  `rollback_command_id` int(11) DEFAULT NULL,
  `fetch_token` char(64) DEFAULT NULL,
  `token_used_at` datetime DEFAULT NULL,
  `checkin_before` datetime DEFAULT NULL,
  `applied_at` datetime DEFAULT NULL,
  `recovery_deadline` datetime DEFAULT NULL,
  `finished_at` datetime DEFAULT NULL,
  `detail` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fetch_token` (`fetch_token`),
  KEY `idx_deployment` (`deployment_id`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_deployments` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `template_id` int(11) NOT NULL,
  `revision_id` int(11) NOT NULL,
  `status` enum('planned','approved','running','completed','stopped','cancelled') NOT NULL DEFAULT 'planned',
  `notes` varchar(255) DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `planned_by` varchar(512) NOT NULL DEFAULT '',
  `two_person` tinyint(1) NOT NULL DEFAULT 0,
  `impact_reason` varchar(255) NOT NULL DEFAULT '',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `approved_by` varchar(64) DEFAULT NULL,
  `approved_at` datetime DEFAULT NULL,
  `started_at` datetime DEFAULT NULL,
  `finished_at` datetime DEFAULT NULL,
  `detail` text DEFAULT NULL,
  `coordination` enum('sequential','all_or_nothing') NOT NULL DEFAULT 'sequential' COMMENT 'all_or_nothing: targets apply together, are confirmed together after link_check, and roll back together',
  `link_check` text DEFAULT NULL COMMENT 'JSON [{firewall_id, peer_public_key}]: a fresh WireGuard handshake required on each before confirming',
  `scheduled_for` datetime DEFAULT NULL,
  `scheduled_by` varchar(64) DEFAULT NULL,
  `schedule_backup_requested_at` datetime DEFAULT NULL,
  `mode` enum('apply','remove') NOT NULL DEFAULT 'apply' COMMENT 'apply a revision, or remove the template''s managed objects',
  `push_when_ready_user_id` int(11) DEFAULT NULL COMMENT 'administrator who asked for it; NULL = not requested',
  `push_when_ready_at` datetime DEFAULT NULL COMMENT 'when it was requested; it expires after 30 minutes',
  `push_when_ready_result` varchar(255) DEFAULT NULL COMMENT 'outcome of the last request: pushed, or why it was not',
  PRIMARY KEY (`id`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_exceptions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) NOT NULL,
  `object_key` varchar(64) NOT NULL COMMENT 'Component key, or * for the whole template',
  `reason` varchar(512) NOT NULL,
  `owner` varchar(128) NOT NULL,
  `expires_at` datetime DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_fw_tpl` (`firewall_id`,`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_firewall_locks` (
  `firewall_id` int(11) NOT NULL,
  `target_id` int(11) NOT NULL,
  `acquired_at` datetime NOT NULL,
  `expires_at` datetime NOT NULL,
  PRIMARY KEY (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='One in-flight policy deployment per firewall';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_firewall_state` (
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) NOT NULL,
  `desired_revision_id` int(11) DEFAULT NULL,
  `last_applied_revision_id` int(11) DEFAULT NULL,
  `last_applied_at` datetime DEFAULT NULL,
  `last_deployment_id` int(11) DEFAULT NULL,
  `compliance` enum('compliant','drifted','pending','exception','conflict','invalid','unknown') NOT NULL DEFAULT 'unknown',
  `evaluated_backup_id` int(11) DEFAULT NULL,
  `out_of_band_changes` int(11) NOT NULL DEFAULT 0,
  `detail` text DEFAULT NULL COMMENT 'JSON summary, no secrets',
  `last_evaluated_at` datetime DEFAULT NULL,
  PRIMARY KEY (`firewall_id`,`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_object_mappings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) NOT NULL,
  `object_key` varchar(64) NOT NULL,
  `target_ref` varchar(128) NOT NULL COMMENT 'Existing alias name, rule uuid or pfSense tracker to adopt',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_mapping` (`firewall_id`,`template_id`,`object_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_template_revisions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `template_id` int(11) NOT NULL,
  `revision` int(11) NOT NULL,
  `status` enum('draft','published','retired') NOT NULL DEFAULT 'draft',
  `content` mediumtext NOT NULL COMMENT 'JSON: {variables:[...], components:[...]}',
  `content_hash` char(64) NOT NULL COMMENT 'sha256 of canonical content; frozen at publish',
  `notes` varchar(255) DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `published_by` varchar(64) DEFAULT NULL,
  `published_at` timestamp NULL DEFAULT NULL,
  `retired_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_template_revision` (`template_id`,`revision`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_templates` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(128) NOT NULL,
  `description` text DEFAULT NULL,
  `is_retired` tinyint(1) NOT NULL DEFAULT 0,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  `managed_by` varchar(32) DEFAULT NULL COMMENT 'Set when a feature owns the template (vpn_remote_access); the generic editor is read-only for it',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `policy_variable_values` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `scope_type` enum('global','customer','site','firewall') NOT NULL,
  `scope_id` int(11) NOT NULL DEFAULT 0 COMMENT '0 for global',
  `template_id` int(11) NOT NULL DEFAULT 0 COMMENT '0 = applies to every template',
  `name` varchar(64) NOT NULL,
  `value` text NOT NULL COMMENT 'JSON-encoded value',
  `updated_by` varchar(64) DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_value` (`scope_type`,`scope_id`,`template_id`,`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `report_ai_summaries` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `input_hash` char(64) NOT NULL COMMENT 'sha256 of provider, model, prompt version and the exact facts sent',
  `provider` varchar(50) NOT NULL,
  `model` varchar(100) DEFAULT NULL,
  `status` enum('ok','discarded','failed') NOT NULL,
  `narrative` text DEFAULT NULL,
  `detail` varchar(255) DEFAULT NULL,
  `prompt_tokens` int(11) DEFAULT NULL,
  `completion_tokens` int(11) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_hash` (`input_hash`,`status`),
  KEY `idx_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `report_deliveries` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `report_id` bigint(20) NOT NULL,
  `recipient_address` varchar(255) NOT NULL,
  `status` enum('queued','sent','failed') NOT NULL DEFAULT 'queued',
  `attempts` tinyint(4) NOT NULL DEFAULT 0,
  `next_attempt_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `last_error` varchar(255) DEFAULT NULL,
  `share_id` bigint(20) DEFAULT NULL,
  `sent_at` timestamp NULL DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_delivery` (`report_id`,`recipient_address`),
  KEY `idx_status` (`status`,`next_attempt_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `report_jobs` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `dedupe_key` char(64) DEFAULT NULL COMMENT 'sha256 of type/scope/period/sections/options; NULL once failed so a retry can be requested',
  `dedupe_source` char(64) NOT NULL,
  `report_type` enum('firewall','site','customer','fleet') NOT NULL,
  `scope_id` int(11) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL COMMENT 'Owning customer; NULL for fleet reports',
  `params` text NOT NULL COMMENT 'JSON: period, timezone, sections, options',
  `status` enum('queued','running','succeeded','failed','cancelled') NOT NULL DEFAULT 'queued',
  `attempts` tinyint(4) NOT NULL DEFAULT 0,
  `max_attempts` tinyint(4) NOT NULL DEFAULT 3,
  `next_attempt_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `last_error` varchar(512) DEFAULT NULL,
  `report_id` bigint(20) DEFAULT NULL,
  `schedule_id` int(11) DEFAULT NULL,
  `requested_by` varchar(64) DEFAULT NULL,
  `requested_by_user_id` int(11) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `started_at` timestamp NULL DEFAULT NULL,
  `finished_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_dedupe` (`dedupe_key`),
  KEY `idx_status` (`status`,`next_attempt_at`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `report_recipients` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `customer_id` int(11) NOT NULL DEFAULT 0 COMMENT '0 = internal recipients for fleet reports',
  `email` varchar(255) NOT NULL,
  `name` varchar(128) DEFAULT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_recipient` (`customer_id`,`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `report_schedules` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(128) NOT NULL,
  `report_type` enum('firewall','site','customer','fleet') NOT NULL,
  `scope_id` int(11) DEFAULT NULL COMMENT 'firewall_id, site_id or customer_id per type; NULL for fleet',
  `customer_id` int(11) DEFAULT NULL COMMENT 'Owning customer, denormalised for scoping; NULL for fleet',
  `cadence` enum('weekly','monthly') NOT NULL,
  `run_day` tinyint(4) NOT NULL DEFAULT 1 COMMENT 'weekly: 1=Mon..7=Sun; monthly: 1..28',
  `run_hour` tinyint(4) NOT NULL DEFAULT 6 COMMENT 'Local hour in the scope timezone',
  `sections` text DEFAULT NULL COMMENT 'JSON list of section keys',
  `include_ai` tinyint(1) NOT NULL DEFAULT 0,
  `deliver` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Email recipients when ready (also needs the global switch)',
  `enabled` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Off until an administrator enables it',
  `next_run_at` timestamp NULL DEFAULT NULL,
  `last_run_at` timestamp NULL DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_due` (`enabled`,`next_run_at`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `report_shares` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `report_id` bigint(20) NOT NULL,
  `token_hash` char(64) NOT NULL COMMENT 'sha256 of the token; the token itself is never stored',
  `expires_at` timestamp NOT NULL,
  `revoked_at` timestamp NULL DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `last_accessed_at` timestamp NULL DEFAULT NULL,
  `access_count` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_token` (`token_hash`),
  KEY `idx_report` (`report_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `reports` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `job_id` bigint(20) DEFAULT NULL,
  `schedule_id` int(11) DEFAULT NULL,
  `report_type` enum('firewall','site','customer','fleet') NOT NULL,
  `scope_id` int(11) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL COMMENT 'Owning customer; NULL means fleet-wide (unrestricted staff only)',
  `title` varchar(255) NOT NULL,
  `timezone` varchar(64) NOT NULL,
  `period_start` int(10) unsigned NOT NULL COMMENT 'Unix seconds, inclusive',
  `period_end` int(10) unsigned NOT NULL COMMENT 'Unix seconds, exclusive',
  `sections` text NOT NULL,
  `generated_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `generated_by` varchar(64) DEFAULT NULL,
  `html_path` varchar(512) NOT NULL,
  `html_sha256` char(64) NOT NULL,
  `csv_path` varchar(512) DEFAULT NULL,
  `csv_sha256` char(64) DEFAULT NULL,
  `pdf_path` varchar(512) DEFAULT NULL,
  `pdf_sha256` char(64) DEFAULT NULL,
  `pdf_status` enum('ok','unavailable','failed','not_requested') NOT NULL DEFAULT 'not_requested',
  `pdf_error` varchar(255) DEFAULT NULL,
  `snapshot_json` longtext NOT NULL COMMENT 'Metric snapshot and provenance used to build the report',
  `snapshot_sha256` char(64) NOT NULL,
  `ai_status` enum('none','ok','failed','discarded') NOT NULL DEFAULT 'none',
  `portal_published_at` timestamp NULL DEFAULT NULL COMMENT 'Retired 3.150.0 (customer portal removed): always NULL; kept so a rollback to 3.149.x still runs',
  PRIMARY KEY (`id`),
  KEY `idx_customer` (`customer_id`,`generated_at`),
  KEY `idx_generated` (`generated_at`),
  KEY `idx_job` (`job_id`),
  KEY `idx_reports_portal` (`customer_id`,`portal_published_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `request_queue` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `tunnel_port` int(11) DEFAULT NULL,
  `tunnel_pid` int(11) DEFAULT NULL,
  `client_id` varchar(64) NOT NULL,
  `method` varchar(10) NOT NULL DEFAULT 'GET',
  `path` varchar(1024) NOT NULL,
  `headers` text DEFAULT NULL,
  `body` longtext DEFAULT NULL,
  `status` enum('pending','processing','completed','failed','timeout','cancelled') DEFAULT 'pending',
  `response_status` int(11) DEFAULT NULL,
  `response_headers` text DEFAULT NULL,
  `response_body` longtext DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `tunnel_started_at` datetime DEFAULT NULL,
  `last_heartbeat` datetime DEFAULT NULL,
  `connection_attempts` int(11) DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_status` (`firewall_id`,`status`),
  KEY `idx_client_id` (`client_id`),
  CONSTRAINT `request_queue_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_access_grants` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `requested_by` varchar(64) NOT NULL,
  `requested_scope` varchar(255) NOT NULL DEFAULT 'all' COMMENT 'Requester customer scope at request time',
  `requested_at` datetime NOT NULL,
  `timezone` varchar(64) NOT NULL,
  `starts_local` varchar(32) NOT NULL COMMENT 'As entered, in timezone',
  `starts_epoch` bigint(20) NOT NULL,
  `ends_epoch` bigint(20) NOT NULL,
  `duration_minutes` int(11) NOT NULL,
  `rule_spec` text NOT NULL COMMENT 'JSON: interface, protocol, source, destination, port',
  `reason` varchar(1000) NOT NULL,
  `customer_authorization` varchar(1000) NOT NULL,
  `ticket_link_id` bigint(20) DEFAULT NULL,
  `ticket_ref` varchar(64) DEFAULT NULL,
  `ticket_url` varchar(500) DEFAULT NULL,
  `template_id` int(11) DEFAULT NULL,
  `revision_id` int(11) DEFAULT NULL,
  `content_hash` char(64) DEFAULT NULL,
  `activation_deployment_id` int(11) DEFAULT NULL,
  `reversion_deployment_id` int(11) DEFAULT NULL,
  `base_backup_id` int(11) DEFAULT NULL,
  `base_fingerprint` char(64) DEFAULT NULL,
  `activation_plan_hash` char(64) DEFAULT NULL,
  `activation_changes` text DEFAULT NULL COMMENT 'JSON: expected activation diff',
  `reversion_changes` text DEFAULT NULL COMMENT 'JSON: expected reversion diff (planned on the projected configuration)',
  `reversion_plan_hash` char(64) DEFAULT NULL,
  `binding_hash` char(64) DEFAULT NULL,
  `approval_hash` char(64) DEFAULT NULL COMMENT 'binding_hash as approved; any later difference refuses automatic action',
  `approved_by` varchar(64) DEFAULT NULL,
  `approved_at` datetime DEFAULT NULL,
  `status` enum('requested','scheduled','activating','active','reverting','revoked','unresolved','activation_failed','rejected','cancelled') NOT NULL DEFAULT 'requested',
  `activation_backup_requested_at` datetime DEFAULT NULL,
  `expiry_backup_requested_at` datetime DEFAULT NULL,
  `active_backup_id` int(11) DEFAULT NULL,
  `active_digest` char(64) DEFAULT NULL COMMENT 'Digest of the rules outside this grant after activation',
  `rule_fingerprint` char(64) DEFAULT NULL COMMENT 'The granted rule as read back after activation',
  `post_check_at` datetime DEFAULT NULL,
  `post_check_detail` varchar(500) DEFAULT NULL,
  `unresolved_code` varchar(32) DEFAULT NULL,
  `unresolved_reason` varchar(500) DEFAULT NULL,
  `escalated_at` datetime DEFAULT NULL,
  `incident_id` bigint(20) DEFAULT NULL,
  `revoked_confirmed_backup_id` int(11) DEFAULT NULL,
  `revoked_at` datetime DEFAULT NULL,
  `detail` varchar(500) DEFAULT NULL,
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_status` (`status`,`starts_epoch`,`ends_epoch`),
  KEY `idx_fw` (`firewall_id`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_analysis_suppressions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `finding_id` char(20) NOT NULL,
  `finding_type` varchar(32) NOT NULL,
  `owner` varchar(100) NOT NULL,
  `reason` varchar(500) NOT NULL,
  `review_at` date NOT NULL,
  `expires_at` date NOT NULL,
  `created_by` varchar(64) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `withdrawn_at` datetime DEFAULT NULL,
  `withdrawn_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_ras_fw` (`firewall_id`,`finding_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_counter_state` (
  `firewall_id` int(11) NOT NULL,
  `rule_key` varchar(80) NOT NULL,
  `packets` bigint(20) unsigned NOT NULL DEFAULT 0,
  `bytes` bigint(20) unsigned DEFAULT NULL,
  `sampled_at` datetime NOT NULL,
  `ruleset_loaded_at` datetime DEFAULT NULL,
  `boot_id` varchar(64) DEFAULT NULL,
  `segment_no` int(10) unsigned NOT NULL DEFAULT 1,
  PRIMARY KEY (`firewall_id`,`rule_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_metadata` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL COMMENT 'Firewall customer when recorded; scope is always re-read from firewalls',
  `rule_kind` enum('filter','port_forward','outbound_nat','one_to_one_nat') NOT NULL,
  `rule_ref` varchar(80) NOT NULL COMMENT 'OPNsense uuid or tracker:N (pfSense)',
  `section` enum('mvc','legacy') NOT NULL DEFAULT 'legacy',
  `rule_label` varchar(255) NOT NULL DEFAULT '' COMMENT 'Last observed description or summary',
  `rule_fingerprint` char(64) DEFAULT NULL COMMENT 'sha256 of the rule as last observed',
  `owner_user_id` int(11) DEFAULT NULL,
  `justification` text DEFAULT NULL,
  `ticket_link_id` bigint(20) DEFAULT NULL COMMENT 'integration_ticket_links.id (ClientSt0r ticket), same customer',
  `ticket_ref` varchar(64) DEFAULT NULL,
  `ticket_url` varchar(500) DEFAULT NULL,
  `customer_authorization` text DEFAULT NULL COMMENT 'Who at the customer authorised the rule, and how',
  `approver_user_id` int(11) DEFAULT NULL,
  `approved_at` datetime DEFAULT NULL,
  `review_interval_days` int(11) NOT NULL DEFAULT 180,
  `review_due_on` date DEFAULT NULL,
  `expires_on` date DEFAULT NULL,
  `renewal_note` varchar(500) DEFAULT NULL,
  `renewed_at` datetime DEFAULT NULL,
  `renewed_by` varchar(64) DEFAULT NULL,
  `notify` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Reminders and escalations raise incidents (alert policy mutes still apply)',
  `status` enum('active','missing','archived') NOT NULL DEFAULT 'active',
  `last_seen_at` datetime DEFAULT NULL,
  `last_seen_backup_id` int(11) DEFAULT NULL,
  `last_observed_backup_id` int(11) DEFAULT NULL,
  `missing_since` datetime DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_by` varchar(64) DEFAULT NULL,
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_rule_section` (`firewall_id`,`rule_kind`,`rule_ref`,`section`),
  KEY `idx_customer` (`customer_id`),
  KEY `idx_due` (`status`,`review_due_on`),
  KEY `idx_owner` (`owner_user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_metadata_history` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `metadata_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `event` varchar(32) NOT NULL,
  `source` enum('user','config_revision','deployment','system') NOT NULL DEFAULT 'user',
  `detail` varchar(1000) DEFAULT NULL,
  `backup_id` int(11) DEFAULT NULL,
  `deployment_id` int(11) DEFAULT NULL,
  `actor` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_meta` (`metadata_id`,`id`),
  KEY `idx_fw` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_optimization_plans` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `kind` enum('disable','delete') NOT NULL,
  `backup_id` int(11) DEFAULT NULL,
  `revision_id` int(11) DEFAULT NULL,
  `deployment_id` int(11) DEFAULT NULL,
  `rules_json` mediumtext NOT NULL COMMENT 'Per rule: ref, section, finding id and type, outcome',
  `summary_json` mediumtext DEFAULT NULL COMMENT 'Reduction estimate with its denominator, exceptions, recovery plan',
  `created_by` varchar(64) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_rop_fw` (`firewall_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_reviews` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `metadata_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `reason` enum('periodic','expiry','manual') NOT NULL DEFAULT 'periodic',
  `due_on` date NOT NULL,
  `status` enum('pending','decided','cancelled') NOT NULL DEFAULT 'pending',
  `open_key` int(11) DEFAULT NULL COMMENT 'metadata_id while pending (one open review per rule); NULL once closed',
  `delegated_to` int(11) DEFAULT NULL COMMENT 'users.id of the delegated reviewer',
  `delegated_by` varchar(64) DEFAULT NULL,
  `delegated_at` datetime DEFAULT NULL,
  `reminder_sent_at` datetime DEFAULT NULL,
  `reminder_incident_id` bigint(20) DEFAULT NULL,
  `escalated_at` datetime DEFAULT NULL,
  `escalation_incident_id` bigint(20) DEFAULT NULL,
  `notify_note` varchar(255) DEFAULT NULL,
  `decision` enum('keep','change','remove') DEFAULT NULL,
  `decision_note` varchar(1000) DEFAULT NULL,
  `decided_by` varchar(64) DEFAULT NULL,
  `decided_at` datetime DEFAULT NULL,
  `plan_deployment_id` int(11) DEFAULT NULL COMMENT 'Planned (unapproved) removal deployment',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_open` (`open_key`),
  KEY `idx_customer` (`customer_id`,`status`,`due_on`),
  KEY `idx_meta` (`metadata_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_usage_intervals` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `rule_key` varchar(80) NOT NULL,
  `revision` char(16) DEFAULT NULL COMMENT 'What the rule matched (inc/rule_usage.php rule_usage_revision); NULL when not in the newest backup',
  `segment_no` int(10) unsigned NOT NULL DEFAULT 1,
  `period_start` datetime NOT NULL,
  `period_end` datetime NOT NULL,
  `packets` bigint(20) unsigned NOT NULL DEFAULT 0,
  `bytes` bigint(20) unsigned DEFAULT NULL,
  `evidence` enum('exact','lower_bound') NOT NULL,
  `reset_reason` varchar(32) DEFAULT NULL,
  `first_hit_at` datetime DEFAULT NULL COMMENT 'End of the first sample interval in which the counter grew (at or before)',
  `last_hit_at` datetime DEFAULT NULL,
  `source` varchar(16) NOT NULL DEFAULT 'pf_counters',
  PRIMARY KEY (`id`),
  KEY `idx_rui_rule` (`firewall_id`,`rule_key`,`period_end`),
  KEY `idx_rui_end` (`period_end`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_usage_sources` (
  `firewall_id` int(11) NOT NULL,
  `last_report_at` datetime DEFAULT NULL,
  `source` varchar(16) DEFAULT NULL,
  `boot_id` varchar(64) DEFAULT NULL,
  `ruleset_loaded_at` datetime DEFAULT NULL,
  `rules_reported` int(10) unsigned NOT NULL DEFAULT 0,
  `rules_attributed` int(10) unsigned NOT NULL DEFAULT 0,
  `revisions_backup_id` int(11) DEFAULT NULL,
  `revisions_json` mediumtext DEFAULT NULL,
  PRIMARY KEY (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `rule_usage_unattributed` (
  `firewall_id` int(11) NOT NULL,
  `day` date NOT NULL,
  `label` varchar(80) NOT NULL,
  `reason` varchar(32) NOT NULL,
  `reports` int(10) unsigned NOT NULL DEFAULT 0,
  `last_packets` bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (`firewall_id`,`day`,`label`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `scheduled_tasks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `task_name` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `schedule` varchar(100) DEFAULT NULL,
  `status` varchar(50) DEFAULT 'active',
  `enabled` tinyint(4) DEFAULT 1,
  `last_run` datetime DEFAULT NULL,
  `next_run` datetime DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `script_path` varchar(255) DEFAULT NULL,
  `expected_interval_minutes` int(11) DEFAULT NULL,
  `last_status` varchar(20) DEFAULT NULL,
  `last_duration_ms` int(11) DEFAULT NULL,
  `last_message` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `task_name` (`task_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `schema_migrations` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `migration` varchar(255) NOT NULL,
  `checksum` char(64) NOT NULL,
  `applied_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_migration` (`migration`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_feed_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `provider_id` int(11) NOT NULL,
  `at` datetime NOT NULL,
  `kind` varchar(24) NOT NULL COMMENT 'updated|unchanged|not_modified|failed|rejected|held|activated|rolled_back|stale|tested',
  `detail` varchar(500) NOT NULL DEFAULT '',
  `actor` varchar(100) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_feed_events` (`provider_id`,`at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_feed_providers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `slug` varchar(64) NOT NULL,
  `name` varchar(120) NOT NULL,
  `description` varchar(500) NOT NULL DEFAULT '',
  `builtin` tinyint(1) NOT NULL DEFAULT 0,
  `customer_id` int(11) DEFAULT NULL COMMENT 'Customer-specific feed; NULL = global',
  `list_kind` enum('block','allow') NOT NULL DEFAULT 'block',
  `category` varchar(32) NOT NULL DEFAULT 'reputation' COMMENT 'reputation|c2|botnet|abuse|anonymity|malware_url|geo|custom',
  `risk` enum('high','medium','low') NOT NULL DEFAULT 'medium',
  `data_types` varchar(64) NOT NULL DEFAULT 'ipv4' COMMENT 'Comma list of ipv4,ipv6,domain,url,geo',
  `format` varchar(32) NOT NULL DEFAULT 'plain',
  `source_url` varchar(500) NOT NULL DEFAULT '',
  `enabled` tinyint(1) NOT NULL DEFAULT 0,
  `auth_type` enum('none','header','query') NOT NULL DEFAULT 'none',
  `auth_name` varchar(64) NOT NULL DEFAULT '' COMMENT 'Header or query parameter carrying the credential',
  `credential_enc` text DEFAULT NULL COMMENT 'opnmgr_encrypt()ed API key; never returned to the browser',
  `refresh_minutes` int(11) NOT NULL DEFAULT 1440,
  `min_refresh_minutes` int(11) NOT NULL DEFAULT 60 COMMENT 'Provider-imposed lower bound',
  `confidence_threshold` int(11) DEFAULT NULL COMMENT '0-100 where the provider reports confidence',
  `max_entries` int(11) NOT NULL DEFAULT 200000,
  `max_bytes` int(11) NOT NULL DEFAULT 16777216,
  `max_change_pct` int(11) NOT NULL DEFAULT 50 COMMENT 'Larger relative change is held for review',
  `stale_after_hours` int(11) NOT NULL DEFAULT 72,
  `stale_action` enum('keep','suspend') NOT NULL DEFAULT 'keep' COMMENT 'keep = last-known-good stays in use while stale',
  `license_name` varchar(120) NOT NULL DEFAULT '',
  `license_url` varchar(500) NOT NULL DEFAULT '',
  `commercial_use` enum('allowed','not_allowed','unclear','own_terms') NOT NULL DEFAULT 'unclear',
  `redistribution` enum('allowed','not_allowed','unclear','own_terms') NOT NULL DEFAULT 'unclear',
  `attribution` varchar(500) NOT NULL DEFAULT '',
  `etag` varchar(255) DEFAULT NULL,
  `last_modified` varchar(64) DEFAULT NULL,
  `current_version_id` int(11) DEFAULT NULL,
  `last_attempt_at` datetime DEFAULT NULL,
  `last_success_at` datetime DEFAULT NULL COMMENT 'Last fetch that produced or confirmed the active dataset',
  `next_refresh_at` datetime DEFAULT NULL,
  `consecutive_failures` int(11) NOT NULL DEFAULT 0,
  `last_error` varchar(255) DEFAULT NULL,
  `quota_limit` int(11) DEFAULT NULL,
  `quota_remaining` int(11) DEFAULT NULL,
  `quota_reset_at` datetime DEFAULT NULL,
  `license_acknowledged_by` varchar(100) DEFAULT NULL COMMENT 'Administrator who confirmed the feed terms permit this use',
  `license_acknowledged_at` datetime DEFAULT NULL,
  `created_by` varchar(100) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `redistribution_confirmed_by` varchar(100) DEFAULT NULL COMMENT 'Administrator who confirmed the terms allow re-serving this feed to firewalls',
  `redistribution_confirmed_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_feed_slug` (`slug`),
  KEY `idx_feed_due` (`enabled`,`next_refresh_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_feed_versions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `provider_id` int(11) NOT NULL,
  `version` int(11) NOT NULL,
  `status` enum('active','held','rejected','superseded') NOT NULL,
  `entry_count` int(11) NOT NULL DEFAULT 0,
  `ipv4_count` int(11) NOT NULL DEFAULT 0,
  `ipv6_count` int(11) NOT NULL DEFAULT 0,
  `added_count` int(11) NOT NULL DEFAULT 0,
  `removed_count` int(11) NOT NULL DEFAULT 0,
  `rejected_count` int(11) NOT NULL DEFAULT 0 COMMENT 'Lines refused (malformed, special-use, too broad)',
  `rejected_sample` text DEFAULT NULL COMMENT 'JSON: up to 20 refused lines with the reason',
  `sha256` char(64) NOT NULL,
  `data` mediumblob DEFAULT NULL COMMENT 'gzcompress()ed newline list of canonical entries (value<TAB>confidence)',
  `reason` varchar(255) DEFAULT NULL COMMENT 'Why held or rejected',
  `fetched_at` datetime NOT NULL,
  `activated_at` datetime DEFAULT NULL,
  `activated_by` varchar(100) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_feed_version` (`provider_id`,`version`),
  KEY `idx_feed_version_status` (`provider_id`,`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_geo_cache` (
  `dataset_id` int(11) NOT NULL,
  `cache_key` char(64) NOT NULL COMMENT 'sha256 of the sorted country selection',
  `entries` int(11) NOT NULL DEFAULT 0,
  `data` mediumblob DEFAULT NULL,
  `created_at` datetime NOT NULL,
  PRIMARY KEY (`dataset_id`,`cache_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_geo_datasets` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `provider_id` int(11) NOT NULL,
  `version` int(11) NOT NULL,
  `status` enum('active','held','superseded') NOT NULL,
  `ranges` int(11) NOT NULL DEFAULT 0,
  `ipv4_ranges` int(11) NOT NULL DEFAULT 0,
  `ipv6_ranges` int(11) NOT NULL DEFAULT 0,
  `unresolved` int(11) NOT NULL DEFAULT 0 COMMENT 'Ranges without a country (reserved / unassigned), not stored',
  `countries` text DEFAULT NULL COMMENT 'JSON country => range count',
  `sha256` char(64) NOT NULL,
  `data` longblob DEFAULT NULL COMMENT 'zlib-compressed "first,last,CC" lines',
  `source_month` char(7) NOT NULL DEFAULT '',
  `reason` varchar(255) DEFAULT NULL,
  `fetched_at` datetime NOT NULL,
  `activated_at` datetime DEFAULT NULL,
  `activated_by` varchar(100) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_geo_version` (`version`),
  KEY `idx_geo_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_manual_entries` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `list_kind` enum('block','allow') NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `value` varchar(64) NOT NULL COMMENT 'Canonical CIDR',
  `family` tinyint(4) NOT NULL,
  `reason` varchar(255) NOT NULL,
  `ticket` varchar(64) DEFAULT NULL,
  `expires_at` datetime DEFAULT NULL,
  `created_by` varchar(100) NOT NULL,
  `created_at` datetime NOT NULL,
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` varchar(100) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_manual_active` (`list_kind`,`revoked_at`,`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_profile_revisions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `profile_id` int(11) NOT NULL,
  `revision` int(11) NOT NULL,
  `status` enum('draft','published','retired') NOT NULL DEFAULT 'draft',
  `settings` text NOT NULL COMMENT 'JSON {protection_key: {enabled, mode, mandatory}}',
  `notes` varchar(500) DEFAULT NULL,
  `template_revision_id` int(11) DEFAULT NULL COMMENT 'The compiled policy template revision (published together)',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `published_by` varchar(64) DEFAULT NULL,
  `published_at` datetime DEFAULT NULL,
  `edited` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Set when a person saves the draft',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_rev` (`profile_id`,`revision`),
  KEY `idx_status` (`profile_id`,`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_profiles` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(64) NOT NULL,
  `description` varchar(500) DEFAULT NULL,
  `builtin` varchar(16) DEFAULT NULL COMMENT 'monitor | standard | enhanced | strict for the shipped profiles; NULL for custom ones',
  `template_id` int(11) DEFAULT NULL COMMENT 'The policy template this profile compiles into',
  `is_retired` tinyint(1) NOT NULL DEFAULT 0,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_name` (`name`),
  UNIQUE KEY `uniq_builtin` (`builtin`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `security_rep_fetches` (
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) NOT NULL,
  `component_key` varchar(48) NOT NULL,
  `fetched_at` datetime NOT NULL,
  `entry_count` int(11) NOT NULL DEFAULT 0,
  `sha256` char(64) NOT NULL,
  `remote_ip` varchar(45) NOT NULL DEFAULT '',
  `fetch_count` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`firewall_id`,`template_id`,`component_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `settings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(64) NOT NULL,
  `value` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `sites` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `customer_id` int(11) NOT NULL,
  `name` varchar(255) NOT NULL,
  `code` varchar(32) DEFAULT NULL,
  `timezone` varchar(64) DEFAULT NULL,
  `address` text DEFAULT NULL,
  `notes` text DEFAULT NULL,
  `maintenance_window_start` time DEFAULT NULL,
  `maintenance_window_end` time DEFAULT NULL,
  `maintenance_window_days` varchar(32) DEFAULT NULL,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  `window_auto_update` tinyint(1) DEFAULT NULL COMMENT 'NULL = inherit from the customer',
  `window_auto_reboot` tinyint(1) DEFAULT NULL COMMENT 'NULL = inherit from the customer',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_customer_site` (`customer_id`,`name`),
  KEY `idx_customer` (`customer_id`),
  CONSTRAINT `fk_sites_customer` FOREIGN KEY (`customer_id`) REFERENCES `customers` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Organisational grouping beneath a customer. Sites do not log in.';
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `snyk_scan_results` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `scan_type` enum('dependencies','code','full','container','iac','license') NOT NULL DEFAULT 'full',
  `status` enum('running','completed','failed') NOT NULL DEFAULT 'running',
  `total_vulnerabilities` int(11) DEFAULT 0,
  `critical_count` int(11) DEFAULT 0,
  `high_count` int(11) DEFAULT 0,
  `medium_count` int(11) DEFAULT 0,
  `low_count` int(11) DEFAULT 0,
  `duration_seconds` int(11) DEFAULT 0,
  `scan_output` longtext DEFAULT NULL,
  `error_message` text DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `completed_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_created` (`created_at`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `ssh_access_sessions` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `source_ip` varchar(45) NOT NULL,
  `ssh_port` int(11) DEFAULT 22,
  `tunnel_port` int(11) NOT NULL,
  `rule_label` varchar(255) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `expires_at` timestamp NULL DEFAULT NULL,
  `last_activity` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `status` enum('active','expired','closed') DEFAULT 'active',
  `proxy_path` varchar(255) DEFAULT NULL,
  `closed_reason` varchar(255) DEFAULT NULL,
  `created_by_user_id` int(11) DEFAULT NULL COMMENT 'MSP user who opened the session; NULL for rows predating 3.12.0',
  `created_by_username` varchar(64) DEFAULT NULL,
  `access_token` varchar(64) DEFAULT NULL COMMENT 'Unguessable per-session token, required by tunnel_proxy.php',
  PRIMARY KEY (`id`),
  KEY `idx_status` (`status`),
  KEY `idx_expires` (`expires_at`),
  KEY `idx_created_by` (`created_by_user_id`),
  KEY `ssh_access_sessions_ibfk_1` (`firewall_id`),
  CONSTRAINT `ssh_access_sessions_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `ssh_tunnels` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `session_id` varchar(64) NOT NULL,
  `proxy_port` int(11) NOT NULL,
  `tunnel_port` int(11) DEFAULT NULL,
  `status` enum('pending','establishing','active','failed','expired') DEFAULT 'pending',
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `established_at` timestamp NULL DEFAULT NULL,
  `last_activity` timestamp NULL DEFAULT NULL,
  `expires_at` timestamp NULL DEFAULT NULL,
  `error_message` text DEFAULT NULL,
  `user_id` int(11) DEFAULT NULL,
  `client_ip` varchar(45) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `session_id` (`session_id`),
  KEY `idx_session` (`session_id`),
  KEY `idx_firewall` (`firewall_id`),
  KEY `idx_status` (`status`),
  KEY `idx_expires` (`expires_at`),
  CONSTRAINT `ssh_tunnels_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `sso_identities` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `method` varchar(8) NOT NULL COMMENT 'ldap or saml',
  `provider` varchar(255) NOT NULL COMMENT 'LDAP base DN or SAML IdP entity ID',
  `subject` varchar(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL COMMENT 'Directory unique id or DN, or SAML NameID',
  `link_key` char(64) NOT NULL COMMENT 'SHA-256 of method, provider and subject',
  `linked_at` datetime NOT NULL DEFAULT current_timestamp(),
  `last_login_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_sso_identity_link` (`link_key`),
  UNIQUE KEY `uq_sso_identity_user_method` (`user_id`,`method`),
  CONSTRAINT `fk_sso_identity_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `sso_oidc_replay` (
  `token_sha256` char(64) NOT NULL COMMENT 'SHA-256 of an accepted ID token',
  `expires_at` datetime NOT NULL COMMENT 'The token exp claim, after which the row is purged',
  PRIMARY KEY (`token_sha256`),
  KEY `idx_sso_replay_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `sso_saml_replay` (
  `id_sha256` char(64) NOT NULL COMMENT 'SHA-256 of an accepted Response or Assertion ID (prefixed by its kind)',
  `expires_at` datetime NOT NULL COMMENT 'The assertion NotOnOrAfter, after which the row is purged',
  PRIMARY KEY (`id_sha256`),
  KEY `idx_sso_saml_replay_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `system_logs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `timestamp` timestamp NULL DEFAULT current_timestamp(),
  `level` enum('INFO','WARNING','ERROR','DEBUG') DEFAULT 'INFO',
  `category` varchar(50) NOT NULL,
  `message` text NOT NULL,
  `user_id` int(11) DEFAULT NULL,
  `ip_address` varchar(45) DEFAULT NULL,
  `firewall_id` int(11) DEFAULT NULL,
  `additional_data` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL CHECK (json_valid(`additional_data`)),
  PRIMARY KEY (`id`),
  KEY `idx_timestamp` (`timestamp`),
  KEY `idx_level` (`level`),
  KEY `idx_category` (`category`),
  KEY `idx_firewall_id` (`firewall_id`),
  CONSTRAINT `system_logs_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `tags` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(64) NOT NULL,
  `color` varchar(7) DEFAULT '#3b82f6',
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `todo_comments` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `todo_id` int(11) NOT NULL,
  `comment` text NOT NULL,
  `author` varchar(100) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_todo_id` (`todo_id`),
  CONSTRAINT `todo_comments_ibfk_1` FOREIGN KEY (`todo_id`) REFERENCES `todos` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `todos` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `title` varchar(255) NOT NULL,
  `description` text DEFAULT NULL,
  `category` enum('feature','improvement','maintenance','documentation') DEFAULT 'feature',
  `priority` enum('low','medium','high','urgent') DEFAULT 'medium',
  `status` enum('backlog','planned','in-progress','testing','completed','cancelled') DEFAULT 'backlog',
  `component` varchar(100) DEFAULT NULL,
  `assigned_to` varchar(100) DEFAULT NULL,
  `estimated_hours` int(11) DEFAULT NULL,
  `target_version` varchar(20) DEFAULT NULL,
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `completed_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_status` (`status`),
  KEY `idx_priority` (`priority`),
  KEY `idx_component` (`component`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `tunnel_origin_tokens` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `kind` enum('handoff','grant') NOT NULL,
  `token_hash` char(64) NOT NULL,
  `session_id` int(11) NOT NULL,
  `user_id` int(11) NOT NULL,
  `next_path` varchar(1024) NOT NULL DEFAULT '',
  `expires_at` datetime NOT NULL,
  `used_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_tunnel_origin_token` (`token_hash`),
  KEY `idx_tunnel_origin_expiry` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `update_campaign_targets` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `campaign_id` int(11) NOT NULL,
  `firewall_id` int(11) NOT NULL,
  `ring` enum('canary','pilot','production') NOT NULL,
  `status` enum('pending','holding','dispatched','succeeded','failed','skipped') NOT NULL DEFAULT 'pending',
  `hold_reason` varchar(255) DEFAULT NULL COMMENT 'Why a target is not being dispatched yet, e.g. HA partner in progress',
  `command_id` int(11) DEFAULT NULL,
  `version_before` varchar(64) DEFAULT NULL,
  `version_after` varchar(64) DEFAULT NULL,
  `dispatched_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `result` text DEFAULT NULL,
  `customer_baseline` text DEFAULT NULL COMMENT 'JSON: each customer check result just before dispatch',
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_campaign_firewall` (`campaign_id`,`firewall_id`),
  KEY `idx_campaign_status` (`campaign_id`,`status`),
  KEY `idx_firewall` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `update_campaigns` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `description` varchar(512) DEFAULT NULL,
  `target_version` varchar(64) DEFAULT NULL COMMENT 'Informational: what we expect to end up on',
  `operation` enum('check','install') NOT NULL DEFAULT 'install',
  `status` enum('draft','running','paused','completed','cancelled') NOT NULL DEFAULT 'draft',
  `current_ring` enum('canary','pilot','production') DEFAULT NULL,
  `auto_progress` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Advance to the next ring without a human approving it',
  `reboot_if_required` tinyint(1) NOT NULL DEFAULT 0,
  `respect_maintenance` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Only dispatch inside a maintenance window when one is defined',
  `ha_safe` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Never dispatch to both members of a CARP pair at once',
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `started_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `customer_checks` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Gate promotion and CARP sequencing on customer-side probe checks',
  PRIMARY KEY (`id`),
  KEY `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `updater_checkins` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `updater_version` varchar(50) DEFAULT NULL,
  `checkin_time` timestamp NULL DEFAULT current_timestamp(),
  `last_update_check` timestamp NULL DEFAULT NULL,
  `updates_available` int(11) DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_time` (`firewall_id`,`checkin_time`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `updater_commands` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `command_type` enum('AGENT_UPDATE','SYSTEM_UPDATE','COMMAND') NOT NULL,
  `command` text NOT NULL,
  `description` varchar(255) NOT NULL,
  `status` enum('pending','sent','success','failed') DEFAULT 'pending',
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `sent_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `result` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_firewall_status` (`firewall_id`,`status`),
  KEY `idx_created_at` (`created_at`),
  CONSTRAINT `updater_commands_ibfk_1` FOREIGN KEY (`firewall_id`) REFERENCES `firewalls` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `user_customer_scopes` (
  `user_id` int(11) NOT NULL,
  `customer_id` int(11) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`user_id`,`customer_id`),
  KEY `idx_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `users` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `password` varchar(255) NOT NULL,
  `email` varchar(128) DEFAULT NULL,
  `timezone` varchar(50) DEFAULT 'America/Chicago',
  `alert_levels` set('info','warning','critical') DEFAULT 'warning,critical',
  `twofa_secret` varchar(32) DEFAULT NULL,
  `role` enum('admin','technician','readonly','customer') NOT NULL DEFAULT 'technician' COMMENT 'admin (full), technician (operations), readonly (view only): MSP staff, the only roles that sign in. customer: retired in 3.150.0 (old portal accounts, cannot sign in)',
  `created_at` timestamp NULL DEFAULT current_timestamp(),
  `totp_secret` text DEFAULT NULL,
  `first_name` varchar(100) DEFAULT NULL,
  `last_name` varchar(100) DEFAULT NULL,
  `recovery_codes` text DEFAULT NULL,
  `last_login` timestamp NULL DEFAULT NULL,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `mfa_enforced_at` timestamp NULL DEFAULT NULL,
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  `session_version` int(11) NOT NULL DEFAULT 0 COMMENT 'Bumped to revoke every existing session for this account',
  `totp_last_counter` bigint(20) DEFAULT NULL,
  `oidc_issuer` varchar(255) DEFAULT NULL COMMENT 'OIDC provider (issuer) this account is linked to, NULL = not linked',
  `oidc_subject` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL COMMENT 'OIDC sub claim of the linked identity',
  `oidc_link_key` char(64) DEFAULT NULL COMMENT 'SHA-256 of issuer and subject, unique per provider identity',
  `oidc_linked_at` datetime DEFAULT NULL COMMENT 'When the OIDC link was recorded',
  `customer_id` int(11) DEFAULT NULL COMMENT 'Retired 3.150.0: the customer an old customer portal account belonged to (history only); NULL for staff',
  PRIMARY KEY (`id`),
  UNIQUE KEY `username` (`username`),
  UNIQUE KEY `uq_users_oidc_link` (`oidc_link_key`),
  KEY `idx_role` (`role`),
  KEY `idx_is_active` (`is_active`),
  KEY `idx_users_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
SET @saved_cs_client     = @@character_set_client;
SET character_set_client = utf8mb4;
/*!50001 CREATE OR REPLACE VIEW `v_firewall_wan_status` AS SELECT
 1 AS `firewall_id`,
  1 AS `hostname`,
  1 AS `wan_ip`,
  1 AS `firewall_status`,
  1 AS `wan_interfaces`,
  1 AS `wan_groups`,
  1 AS `interface_name`,
  1 AS `interface_status`,
  1 AS `interface_ip`,
  1 AS `media`,
  1 AS `rx_bytes`,
  1 AS `tx_bytes`,
  1 AS `rx_errors`,
  1 AS `tx_errors`,
  1 AS `last_updated` */;
SET character_set_client = @saved_cs_client;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_activity` (
  `firewall_id` int(11) NOT NULL,
  `vpn_type` varchar(16) NOT NULL,
  `name` varchar(128) NOT NULL,
  `last_rx` bigint(20) DEFAULT NULL,
  `last_tx` bigint(20) DEFAULT NULL,
  `first_seen_at` datetime NOT NULL,
  `last_change_at` datetime DEFAULT NULL COMMENT 'Counters last observed to increase; NULL if never seen to move',
  `observed_at` datetime NOT NULL,
  PRIMARY KEY (`firewall_id`,`vpn_type`,`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_config_cache` (
  `firewall_id` int(11) NOT NULL,
  `backup_id` int(11) DEFAULT NULL,
  `fingerprint` char(64) DEFAULT NULL COMMENT 'sha256 of the config file the slice was built from',
  `config_time` datetime DEFAULT NULL COMMENT 'When that backup was taken',
  `collected_at` datetime NOT NULL,
  `slice` mediumtext NOT NULL COMMENT 'JSON: vpn, interfaces, routes, gateways, nat, filter_rules; no secrets',
  PRIMARY KEY (`firewall_id`),
  KEY `idx_backup` (`backup_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_designs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `design` text NOT NULL,
  `layout` text DEFAULT NULL,
  `created_by` varchar(64) NOT NULL DEFAULT '',
  `owner_user_id` int(11) DEFAULT NULL,
  `customer_id` int(11) DEFAULT NULL COMMENT 'Set when the design covers exactly one customer',
  `scope_key` varchar(191) NOT NULL DEFAULT 'u' COMMENT 'Sorted customer ids of the referenced firewalls, u = a firewall without customer',
  `visibility` enum('private','customer_read','customer_edit') NOT NULL DEFAULT 'private',
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_vpn_design_scope_name` (`scope_key`,`name`),
  KEY `idx_vpn_design_customer` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_diagnostic_runs` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `run_group` char(32) NOT NULL COMMENT 'Legs of one coordinated check share this',
  `leg` varchar(16) NOT NULL DEFAULT 'source' COMMENT 'source | peer',
  `firewall_id` int(11) NOT NULL,
  `tunnel_key` varchar(191) DEFAULT NULL,
  `method` varchar(12) NOT NULL,
  `target` varchar(64) NOT NULL,
  `port` int(11) DEFAULT NULL,
  `source_address` varchar(64) DEFAULT NULL COMMENT 'Address the probe was bound to (-S / -s)',
  `source_interface` varchar(64) DEFAULT NULL,
  `source_reason` varchar(255) DEFAULT NULL,
  `command_id` int(11) DEFAULT NULL,
  `status` varchar(16) NOT NULL DEFAULT 'queued' COMMENT 'queued | completed | failed | refused | expired',
  `outcome` varchar(16) DEFAULT NULL COMMENT 'reachable | unreachable | inconclusive',
  `summary` varchar(500) DEFAULT NULL,
  `result_excerpt` text DEFAULT NULL,
  `incident_id` bigint(20) DEFAULT NULL,
  `user_id` int(11) DEFAULT NULL,
  `username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `completed_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_group` (`run_group`),
  KEY `idx_fw_time` (`firewall_id`,`created_at`),
  KEY `idx_user_time` (`user_id`,`created_at`),
  KEY `idx_command` (`command_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_hand_made_secrets` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `tunnel_ref` varchar(80) NOT NULL COMMENT 'Swanctl connection uuid or legacy ikeid:N',
  `secret_enc` text NOT NULL COMMENT 'Encrypted pre-shared key',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_vpn_hm_secret_fw` (`firewall_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_ipsec_links` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `template_id` int(11) DEFAULT NULL,
  `name` varchar(64) NOT NULL COMMENT 'Connection description on the firewall(s)',
  `mode` enum('managed','external') NOT NULL DEFAULT 'managed',
  `a_firewall_id` int(11) NOT NULL,
  `a_endpoint` varchar(255) NOT NULL COMMENT 'Public address or DNS name of side A; also its IKE identity',
  `a_wan_interface` varchar(32) NOT NULL DEFAULT 'wan',
  `a_networks` text NOT NULL COMMENT 'JSON: networks behind side A',
  `b_firewall_id` int(11) DEFAULT NULL COMMENT 'NULL for a device outside OPNManager',
  `b_endpoint` varchar(255) NOT NULL,
  `b_wan_interface` varchar(32) DEFAULT NULL,
  `b_networks` text NOT NULL,
  `b_label` varchar(128) DEFAULT NULL COMMENT 'Name of the outside device',
  `ike_proposal` varchar(64) NOT NULL DEFAULT 'aes256gcm16-sha256-x25519',
  `esp_proposal` varchar(64) NOT NULL DEFAULT 'aes256gcm16-x25519',
  `psk_enc` text NOT NULL,
  `status` enum('active','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_a` (`a_firewall_id`,`status`),
  KEY `idx_b` (`b_firewall_id`,`status`),
  KEY `idx_template` (`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_ipsec_ra_servers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) DEFAULT NULL,
  `name` varchar(64) NOT NULL COMMENT 'Connection description on the firewall',
  `endpoint_host` varchar(255) NOT NULL COMMENT 'Address or DNS name clients connect to; the server identity and certificate name',
  `wan_interface` varchar(32) NOT NULL DEFAULT 'wan',
  `pool_cidr` varchar(43) NOT NULL COMMENT 'Virtual address pool for clients',
  `peer_dns` varchar(255) DEFAULT NULL COMMENT 'Comma-separated DNS servers pushed to clients',
  `access_mode` enum('split','full') NOT NULL DEFAULT 'split',
  `local_networks` text NOT NULL COMMENT 'JSON: networks clients reach (split tunnel); empty for full tunnel',
  `ike_proposal` varchar(64) NOT NULL,
  `esp_proposal` varchar(64) NOT NULL,
  `ca_cert` text NOT NULL,
  `ca_key_enc` text NOT NULL,
  `server_cert` text NOT NULL,
  `server_key_enc` text NOT NULL,
  `status` enum('active','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_fw` (`firewall_id`,`status`),
  KEY `idx_template` (`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_ipsec_ra_users` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `server_id` int(11) NOT NULL,
  `username` varchar(64) NOT NULL COMMENT 'EAP identity',
  `owner` varchar(128) DEFAULT NULL,
  `password_enc` text NOT NULL,
  `status` enum('active','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `removed_at` timestamp NULL DEFAULT NULL,
  `removed_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_server` (`server_id`,`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_layout_prefs` (
  `user_id` int(11) NOT NULL,
  `view_key` varchar(32) NOT NULL DEFAULT 'topology',
  `prefs` text NOT NULL COMMENT 'JSON: node positions, filters, view mode',
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`user_id`,`view_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_ovpn_clients` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `server_id` int(11) NOT NULL,
  `name` varchar(64) NOT NULL,
  `owner` varchar(128) DEFAULT NULL,
  `common_name` varchar(80) NOT NULL COMMENT 'Certificate CN; changes on every reissue so the old certificate can be blocked',
  `cert_serial` varchar(40) NOT NULL,
  `cert_pem` text NOT NULL COMMENT 'Public certificate only',
  `expires_at` datetime DEFAULT NULL COMMENT 'The certificate is not valid after this; NULL = the default lifetime',
  `status` enum('active','revoked','superseded') NOT NULL DEFAULT 'active',
  `key_version` int(11) NOT NULL DEFAULT 1,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `revoked_at` datetime DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_cn` (`server_id`,`common_name`),
  KEY `idx_server` (`server_id`,`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_ovpn_links` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `template_id` int(11) DEFAULT NULL,
  `name` varchar(64) NOT NULL COMMENT 'Instance description on the firewall(s)',
  `mode` enum('managed','external') NOT NULL DEFAULT 'managed',
  `a_firewall_id` int(11) NOT NULL COMMENT 'The server side',
  `a_endpoint` varchar(255) NOT NULL COMMENT 'Public address or DNS name the client connects to',
  `a_wan_interface` varchar(32) NOT NULL DEFAULT 'wan',
  `a_networks` text NOT NULL COMMENT 'JSON: networks behind side A',
  `b_firewall_id` int(11) DEFAULT NULL COMMENT 'The client side; NULL for a device outside OPNManager',
  `b_networks` text NOT NULL COMMENT 'JSON: networks behind side B',
  `b_label` varchar(128) DEFAULT NULL COMMENT 'Name of the outside device',
  `listen_port` int(11) NOT NULL,
  `tunnel_cidr` varchar(43) NOT NULL COMMENT 'The /30 transfer network',
  `ca_cert` text NOT NULL COMMENT 'PEM',
  `ca_key_enc` text NOT NULL COMMENT 'Encrypted PEM; never written to a firewall',
  `server_cert` text NOT NULL COMMENT 'PEM',
  `server_key_enc` text NOT NULL,
  `client_cn` varchar(80) NOT NULL,
  `client_cert` text NOT NULL COMMENT 'PEM',
  `client_key_enc` text DEFAULT NULL COMMENT 'Encrypted PEM; NULL for an outside device (shown once, never stored)',
  `tls_key_enc` text NOT NULL COMMENT 'Encrypted OpenVPN static key (tls-crypt)',
  `status` enum('active','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_a` (`a_firewall_id`,`status`),
  KEY `idx_b` (`b_firewall_id`,`status`),
  KEY `idx_template` (`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_ovpn_servers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) DEFAULT NULL,
  `name` varchar(64) NOT NULL,
  `protocol` enum('udp','tcp') NOT NULL DEFAULT 'udp',
  `listen_port` int(11) NOT NULL,
  `tunnel_cidr` varchar(43) NOT NULL,
  `endpoint_host` varchar(255) NOT NULL,
  `peer_dns` varchar(255) DEFAULT NULL,
  `dns_domain` varchar(255) DEFAULT NULL,
  `access_mode` enum('split','full') NOT NULL DEFAULT 'split',
  `allowed_networks` text NOT NULL COMMENT 'JSON list of networks clients may reach (split tunnel)',
  `wan_interface` varchar(32) NOT NULL DEFAULT 'wan',
  `auth_servers` varchar(255) DEFAULT NULL COMMENT 'Comma-separated authentication server names on the firewall; empty = certificate only',
  `ca_cert` text NOT NULL COMMENT 'PEM',
  `ca_key_enc` text NOT NULL COMMENT 'Encrypted PEM; never written to a firewall',
  `ca_serial` bigint(20) NOT NULL DEFAULT 1,
  `server_cert` text NOT NULL COMMENT 'PEM',
  `server_key_enc` text NOT NULL,
  `tls_key_enc` text NOT NULL COMMENT 'Encrypted OpenVPN static key (tls-crypt)',
  `status` enum('active','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_fw` (`firewall_id`,`status`),
  KEY `idx_template` (`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_peer_pairings` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `kind` enum('pair','unpair','classify') NOT NULL,
  `endpoint_a` varchar(191) NOT NULL COMMENT 'Endpoint key; for pair/unpair the lexically smaller of the two',
  `endpoint_b` varchar(191) NOT NULL DEFAULT '' COMMENT 'Other endpoint key; empty for classify',
  `classification` varchar(24) DEFAULT NULL COMMENT 'classify only: site_to_site | remote_access | external | unknown',
  `note` varchar(255) DEFAULT NULL,
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_pairing` (`kind`,`endpoint_a`,`endpoint_b`),
  KEY `idx_a` (`endpoint_a`),
  KEY `idx_b` (`endpoint_b`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_wg_links` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `template_id` int(11) DEFAULT NULL,
  `name` varchar(64) NOT NULL COMMENT 'Instance name on both firewalls',
  `tunnel_cidr` varchar(43) NOT NULL COMMENT 'A /30 transfer network: side A takes the first host, side B the second',
  `keepalive` int(11) NOT NULL DEFAULT 25,
  `a_firewall_id` int(11) NOT NULL,
  `a_port` int(11) NOT NULL,
  `a_endpoint` varchar(255) NOT NULL,
  `a_wan_interface` varchar(32) NOT NULL DEFAULT 'wan',
  `a_networks` text NOT NULL COMMENT 'JSON: networks behind side A that side B reaches',
  `a_public_key` varchar(64) NOT NULL,
  `a_private_key_enc` text NOT NULL,
  `b_firewall_id` int(11) NOT NULL,
  `b_port` int(11) NOT NULL,
  `b_endpoint` varchar(255) NOT NULL,
  `b_wan_interface` varchar(32) NOT NULL DEFAULT 'wan',
  `b_networks` text NOT NULL,
  `b_public_key` varchar(64) NOT NULL,
  `b_private_key_enc` text NOT NULL,
  `psk_enc` text NOT NULL,
  `status` enum('active','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_a` (`a_firewall_id`,`status`),
  KEY `idx_b` (`b_firewall_id`,`status`),
  KEY `idx_template` (`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_wg_peers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `server_id` int(11) NOT NULL,
  `name` varchar(64) NOT NULL COMMENT 'Shown on the firewall (letters, digits, . _ - and spaces)',
  `owner` varchar(128) DEFAULT NULL COMMENT 'Who the client belongs to (free text, never sent to the firewall)',
  `tunnel_ip` varchar(45) NOT NULL,
  `public_key` varchar(64) NOT NULL,
  `psk_enc` text NOT NULL COMMENT 'opnmgr_encrypt(base64 preshared key)',
  `status` enum('active','revoked') NOT NULL DEFAULT 'active',
  `key_version` int(11) NOT NULL DEFAULT 1 COMMENT 'Incremented on every rotation',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `rotated_at` timestamp NULL DEFAULT NULL,
  `revoked_at` timestamp NULL DEFAULT NULL,
  `revoked_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_server` (`server_id`,`status`),
  KEY `idx_server_ip` (`server_id`,`tunnel_ip`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `vpn_wg_servers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `template_id` int(11) DEFAULT NULL COMMENT 'The per-firewall policy template that carries this server',
  `name` varchar(64) NOT NULL,
  `listen_port` int(11) NOT NULL,
  `tunnel_cidr` varchar(43) NOT NULL COMMENT 'Client address pool, e.g. 10.66.0.0/24; the server takes the first host',
  `endpoint_host` varchar(255) NOT NULL COMMENT 'What clients connect to: the WAN address or a DNS name',
  `peer_dns` varchar(255) DEFAULT NULL COMMENT 'DNS servers handed to clients (comma separated)',
  `access_mode` enum('full','split') NOT NULL DEFAULT 'split' COMMENT 'full: all client traffic; split: allowed_networks only',
  `allowed_networks` text DEFAULT NULL COMMENT 'JSON list of networks clients may reach (split tunnel)',
  `wan_interface` varchar(32) NOT NULL DEFAULT 'wan',
  `keepalive` int(11) NOT NULL DEFAULT 25,
  `public_key` varchar(64) NOT NULL,
  `private_key_enc` text NOT NULL COMMENT 'opnmgr_encrypt(base64 private key)',
  `status` enum('active','removed') NOT NULL DEFAULT 'active',
  `created_by` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NULL DEFAULT NULL ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_fw` (`firewall_id`),
  KEY `idx_template` (`template_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE IF NOT EXISTS `window_update_jobs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `firewall_id` int(11) NOT NULL,
  `kind` enum('scheduled','automatic') NOT NULL,
  `reboot_if_required` tinyint(1) NOT NULL DEFAULT 0,
  `status` enum('pending','dispatched','reboot_wait','rebooting','succeeded','failed','cancelled','skipped') NOT NULL DEFAULT 'pending',
  `hold_reason` varchar(255) DEFAULT NULL COMMENT 'Why a pending job has not started yet',
  `window_opened_at` datetime DEFAULT NULL COMMENT 'Start of the window occurrence the job ran in (manager time)',
  `auto_occurrence` datetime DEFAULT NULL COMMENT 'Automatic jobs only: the occurrence they belong to; one per firewall',
  `command_id` int(11) DEFAULT NULL COMMENT 'install_updates command',
  `reboot_command_id` int(11) DEFAULT NULL,
  `version_before` varchar(64) DEFAULT NULL,
  `version_after` varchar(64) DEFAULT NULL,
  `created_by_user_id` int(11) DEFAULT NULL,
  `created_by_username` varchar(64) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `dispatched_at` timestamp NULL DEFAULT NULL,
  `reboot_at` timestamp NULL DEFAULT NULL,
  `completed_at` timestamp NULL DEFAULT NULL,
  `result` text DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_automatic_occurrence` (`firewall_id`,`auto_occurrence`),
  KEY `idx_status` (`status`),
  KEY `idx_firewall_created` (`firewall_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!50001 DROP VIEW IF EXISTS `v_firewall_wan_status`*/;
/*!50001 SET @saved_cs_client          = @@character_set_client */;
/*!50001 SET @saved_cs_results         = @@character_set_results */;
/*!50001 SET @saved_col_connection     = @@collation_connection */;
/*!50001 SET character_set_client      = utf8mb3 */;
/*!50001 SET character_set_results     = utf8mb3 */;
/*!50001 SET collation_connection      = utf8mb3_general_ci */;
/*!50001 CREATE ALGORITHM=UNDEFINED */

/*!50001 VIEW `v_firewall_wan_status` AS select `f`.`id` AS `firewall_id`,`f`.`hostname` AS `hostname`,`f`.`wan_ip` AS `wan_ip`,`f`.`status` AS `firewall_status`,`f`.`wan_interfaces` AS `wan_interfaces`,`f`.`wan_groups` AS `wan_groups`,`w`.`interface_name` AS `interface_name`,`w`.`status` AS `interface_status`,`w`.`ip_address` AS `interface_ip`,`w`.`media` AS `media`,`w`.`rx_bytes` AS `rx_bytes`,`w`.`tx_bytes` AS `tx_bytes`,`w`.`rx_errors` AS `rx_errors`,`w`.`tx_errors` AS `tx_errors`,`w`.`last_updated` AS `last_updated` from (`firewalls` `f` left join `firewall_wan_interfaces` `w` on(`f`.`id` = `w`.`firewall_id`)) where `f`.`status` <> 'deleted' order by `f`.`id`,`w`.`interface_name` */;
/*!50001 SET character_set_client      = @saved_cs_client */;
/*!50001 SET character_set_results     = @saved_cs_results */;
/*!50001 SET collation_connection      = @saved_col_connection */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;


-- -----------------------------------------------------------------------------
-- Reference data
-- -----------------------------------------------------------------------------
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

LOCK TABLES `approved_commands` WRITE;
/*!40000 ALTER TABLE `approved_commands` DISABLE KEYS */;
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (1,'/sbin/shutdown -r +1 %','Reboot with 1-minute delay','system','HIGH',1,300,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (2,'uptime','Show system uptime','system','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (3,'date','Show current system time','system','LOW',0,5,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (4,'whoami','Show current user','system','LOW',0,5,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (5,'id','Show user and group IDs','system','LOW',0,5,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (6,'uname -a','System information','system','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (7,'freebsd-version','FreeBSD version','system','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (8,'opnsense-version','OPNsense version','system','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (9,'df -h','Disk space usage','system','LOW',0,15,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (10,'ps aux | grep %','Process information','system','LOW',0,15,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (11,'ping -c 4 %','Network connectivity test','network','LOW',0,30,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (12,'netstat -rn','Routing table','network','MEDIUM',0,15,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (13,'ifconfig','Network interfaces','network','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (14,'nslookup %','DNS lookup','network','LOW',0,20,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (15,'pkg info | grep %','List packages','packages','LOW',0,30,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (16,'pkg update','Update package repository','packages','MEDIUM',1,120,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (17,'pkg upgrade -y','Upgrade packages','packages','HIGH',1,600,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (18,'opnsense-update -c','Check OPNsense updates','packages','LOW',0,60,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (19,'opnsense-update -bkf','OPNsense system update','packages','HIGH',1,1800,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (20,'service % status','Service status check','services','LOW',0,15,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (21,'service -e','List enabled services','services','LOW',0,15,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (22,'tail -% /var/log/%','View log files','logs','LOW',0,30,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (23,'grep % /var/log/%','Search log files','logs','LOW',0,45,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (24,'ls -la /var/log/','List log files','logs','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (25,'crontab -l','List cron jobs','agent','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (26,'ls -la /usr/local/bin/opnsense*','List agent files','agent','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (27,'chmod +x /usr/local/bin/%','Fix file permissions','agent','MEDIUM',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (28,'ls -la %','List directory contents','files','LOW',0,15,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (29,'stat %','File information','files','LOW',0,10,'2025-10-11 14:12:21');
INSERT IGNORE INTO `approved_commands` (`id`, `command_pattern`, `description`, `category`, `risk_level`, `requires_confirmation`, `timeout_seconds`, `created_at`) VALUES (30,'md5sum %','File checksum','files','LOW',0,30,'2025-10-11 14:12:21');
/*!40000 ALTER TABLE `approved_commands` ENABLE KEYS */;
UNLOCK TABLES;

LOCK TABLES `features` WRITE;
/*!40000 ALTER TABLE `features` DISABLE KEYS */;
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (1,'Firewall Monitoring','Core Monitoring','production','2.0.0','Real-time monitoring of firewall status, health, and metrics',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (2,'Network Configuration Display','Core Monitoring','production','2.1.0','Display WAN/LAN configuration data with quality indicators',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (3,'SSH Tunnel System','Remote Access','production','2.1.0','On-demand SSH tunnels for secure firewall access',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (4,'Tunnel Proxy','Remote Access','production','2.1.0','HTTP reverse proxy for web UI access through tunnels',1,0,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (5,'AI Configuration Scanning','AI Features','production','2.2.0','AI-powered security analysis of firewall configurations',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (6,'AI Log Analysis','AI Features','production','2.2.0','AI-powered analysis of firewall logs for threat detection',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (7,'Automated Backups','Backup & Restore','production','2.0.0','Scheduled and manual configuration backups',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (8,'Command Execution','Management','production','2.0.0','Remote command queue and execution system',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (9,'Traffic Graphs','Monitoring','production','2.1.0','Real-time traffic visualization with Chart.js',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (10,'System Resource Graphs','Monitoring','production','2.1.0','CPU, Memory, Disk usage graphs',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (11,'Deployment Packages','Deployment','production','2.2.0','Automated package generation for customer deployments',0,1,0,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (12,'Licensing System','Deployment','production','2.2.0','Multi-tier licensing with firewall count enforcement',0,1,0,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (13,'Update Distribution','Deployment','production','2.2.0','Centralized update distribution and version management',0,1,0,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (14,'Network Diagnostic Tools','Tools','development','2.3.0','Ping, traceroute, DNS lookup from firewall',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (15,'WAN Bandwidth Testing','Monitoring','planned','2.3.0','Automated WAN speed testing and tracking',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
INSERT IGNORE INTO `features` (`id`, `name`, `category`, `status`, `version`, `description`, `requires_agent`, `api_enabled`, `multi_tenant`, `tech_details`, `created_at`, `updated_at`) VALUES (16,'DNS Traffic Analysis','Security','planned','2.4.0','DNS enforcement and internet usage analysis',1,1,1,NULL,'2025-10-23 14:54:33','2025-10-23 14:54:33');
/*!40000 ALTER TABLE `features` ENABLE KEYS */;
UNLOCK TABLES;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;


-- -----------------------------------------------------------------------------
-- Data seeded by the migrations
-- -----------------------------------------------------------------------------
INSERT IGNORE INTO `cve_intel_sources` (`source`, `version`, `entries`, `etag`, `last_modified`, `last_attempt_at`, `last_success_at`, `next_refresh_at`, `consecutive_failures`, `last_error`) VALUES ('epss', NULL, '0', NULL, NULL, NULL, NULL, NULL, '0', NULL);
INSERT IGNORE INTO `cve_intel_sources` (`source`, `version`, `entries`, `etag`, `last_modified`, `last_attempt_at`, `last_success_at`, `next_refresh_at`, `consecutive_failures`, `last_error`) VALUES ('kev', NULL, '0', NULL, NULL, NULL, NULL, NULL, '0', NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('automated_backup', 'Nightly configuration backup of every firewall.', 'Daily at 01:00', 'active', '1', NULL, NULL, 'scripts/automated_backup.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('auto_reset_stale_agents', 'Detects stale agents and attempts to restart them.', 'Hourly', 'active', '1', NULL, NULL, 'scripts/auto_reset_stale_agents.php', '60', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('check_backup_health', 'Checks every firewall has a recent, valid backup.', 'Daily at 04:00', 'active', '1', NULL, NULL, 'scripts/check_backup_health.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('cleanup_old_reports', 'Removes AI reports past the retention window.', 'Daily at 03:00', 'active', '1', NULL, NULL, 'cron/cleanup_old_reports.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('cleanup_stuck_commands', 'Requeues or settles commands left in flight.', 'Hourly at :30', 'active', '1', NULL, NULL, 'cron/cleanup_stuck_commands.php', '60', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('connect_directory_preview', 'Agit8or Connect: scheduled customer directory previews (counts only; nothing is imported without an administrator).', 'Hourly at :35', 'active', '1', NULL, NULL, 'cron/connect_directory_preview.php', '60', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('connect_process_inbound', 'Agit8or Connect: retries failed inbound events, retires rotated keys, prunes single-use records.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'cron/connect_process_inbound.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('connect_sync', 'Agit8or Connect: sends changed firewall inventory, health, VPN, posture and drift state to connected applications (only kinds enabled per connection).', 'Every 5 minutes', 'active', '1', NULL, NULL, 'cron/connect_sync.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('emergency_reconcile', 'Security Center: records which firewalls confirmed each emergency block or its removal, and marks expired blocks (the firewalls remove expired entries themselves).', 'Every minute', 'active', '1', NULL, NULL, 'cron/emergency_reconcile.php', '1', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('evaluate_alerts', 'Evaluates alert conditions and raises or resolves them.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'cron/evaluate_alerts.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('exposure_assess', 'Security Center: when automatic assessment is on (off by default, Security > Exposure), assesses every firewall\'s internet exposure and risk score from its configuration and OPNManager\'s records, and keeps the history. Assess now always works.', 'Every 6 hours at :15', 'active', '1', NULL, NULL, 'cron/exposure_assess.php', '360', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('fleet_update_dispatch', 'Drives running update campaigns: retries held targets, auto-progresses rings, completes campaigns.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'cron/fleet_update_dispatch.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('integration_dispatch', 'Routes outbox events, fires escalations and delivers to integration destinations.', 'Every minute', 'active', '1', NULL, NULL, 'cron/integration_dispatch.php', '1', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('integration_poll', 'Polls ticketing destinations for status changes and prunes integration history.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'cron/integration_poll.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('manager_offhost_copy', 'Encrypted off-host copy of this installation\'s backup (database, .env, keys) to the configured destination, sealed to an off-host public key; keeps the configured number of copies. Does nothing until configured on System backup > Recovery.', 'Daily at 02:30', 'active', '1', NULL, NULL, 'cron/manager_offhost_copy.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('monitor_agent_health', 'Marks firewalls offline and reports stuck commands.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'scripts/monitor_agent_health.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('nginx_tunnel_cleanup', 'Removes nginx proxy configs for finished sessions.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'scripts/manage_nginx_tunnel_proxy.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('nightly_backups', 'Configuration backup, second pass.', 'Daily at 02:00', 'active', '1', NULL, NULL, 'cron/nightly_backups.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('php_security_check', 'PHP security of the OPNManager server: package revisions against the security baseline, php.net release data, restart and configuration checks (read-only).', 'Daily at 03:40', 'active', '1', NULL, NULL, 'scripts/php_security_check.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('policy_compliance', 'Evaluates template compliance against the newest backups.', 'Hourly', 'active', '1', NULL, NULL, 'cron/policy_compliance.php', '60', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('policy_reconcile', 'Advances policy deployments: verify read-back, confirm or roll back.', 'Every 2 minutes', 'active', '1', NULL, NULL, 'cron/policy_reconcile.php', '2', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('prune_backups', 'Applies the backup retention window.', 'Daily at 03:30', 'active', '1', NULL, NULL, 'cron/prune_backups.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('prune_telemetry', 'Applies retention to the telemetry and system log tables.', 'Daily at 03:45', 'active', '1', NULL, NULL, 'cron/prune_telemetry.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('report_prune', 'Deletes generated reports past the retention setting.', 'Daily at 03:30', 'active', '1', NULL, NULL, 'cron/report_prune.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('report_run', 'Queues due report schedules, builds queued reports, sends deliveries. Does nothing for schedules/delivery until enabled.', 'Every 10 minutes', 'active', '1', NULL, NULL, 'cron/report_run.php', '10', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('rule_lifecycle', 'Rule lifecycle: recertification reminders and escalation (once each), observed rule changes, temporary access activation and pre-approved reversion with post-checks; unresolved access is escalated, never extended.', 'Every 2 minutes', 'active', '1', NULL, NULL, 'cron/rule_lifecycle.php', '2', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('run_auto_scans', 'Runs AI security scans for firewalls that enabled them.', 'Daily at 02:00', 'active', '1', NULL, NULL, 'scripts/run_auto_scans.php', '1440', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('schedule_speedtest', 'Queues speedtests that are due per firewall interval.', 'Hourly', 'active', '1', NULL, NULL, 'api/schedule_speedtest.php', '60', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('security_feed_refresh', 'Security Center: refreshes enabled threat-intelligence feeds that are due; a failed, empty or malformed refresh never replaces the last-known-good dataset.', 'Every 15 minutes', 'active', '1', NULL, NULL, 'cron/security_feed_refresh.php', '15', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('ssh_access_cleanup', 'Expires temporary SSH access sessions.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'scripts/manage_ssh_access.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('tunnel_health_monitor', 'Re-establishes dead SSH tunnels and reaps expired ones.', 'Every 2 minutes', 'active', '1', NULL, NULL, 'cron/tunnel_health_monitor.php', '2', NULL, NULL, NULL);
INSERT IGNORE INTO `scheduled_tasks` (`task_name`, `description`, `schedule`, `status`, `enabled`, `last_run`, `next_run`, `script_path`, `expected_interval_minutes`, `last_status`, `last_duration_ms`, `last_message`) VALUES ('vpn_topology_refresh', 'Refreshes the VPN configuration cache, records counter movement and prunes old diagnostic runs.', 'Every 5 minutes', 'active', '1', NULL, NULL, 'cron/vpn_topology_refresh.php', '5', NULL, NULL, NULL);
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('address_geocoding_enabled', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('agent_auth_mode', 'require_signed');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('agent_rollout_stage', 'held');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('agent_rollout_version', '');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('agent_signature_window', '300');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_agent_min_version', '1.5.0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_auto_resolve_enabled', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_cpu_threshold', '90');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_disk_threshold', '90');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_memory_threshold', '90');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_notify_max_repeats', '4');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_notify_repeat_minutes', '60');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('alert_sustained_minutes', '15');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('auto_reset_stale_agents_enabled', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('backup_fileless_grace_hours', '48');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('backup_max_bytes', '52428800');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('backup_retention_days', '90');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('backup_retention_min_keep', '3');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('backup_storage_path', '/var/lib/opnmgr/backups');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('bulk_max_targets', '200');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('cert_warn_days_critical', '7');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('cert_warn_days_high', '14');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('cert_warn_days_medium', '30');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('connect_enabled', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('connect_kill_switch', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('connect_public_base_url', '');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('customer_check_result_retention_days', '14');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('customer_check_settle_minutes', '3');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('customer_check_stale_minutes', '10');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('cve_intel_enabled', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('default_timezone', 'America/New_York');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('drift_alert_enabled', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('drift_check_enabled', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('exposure_unknown_share', '50');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('exposure_weights', '{}');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('health_gateway_latency_warn', '150');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('health_gateway_loss_warn', '5');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('integrations_inbound_window_seconds', '300');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('integrations_legacy_email_owner', 'legacy');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('integrations_reopen_window_minutes', '1440');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('log_retention_days', '90');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('platform_verification_stale_hours', '24');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('policy_apply_lab_firewall_ids', '');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('policy_manager_source_ips', '');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('policy_max_backup_age_minutes', '60');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('policy_recovery_window_seconds', '900');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('policy_verify_minutes', '20');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('raw_command_admin_only', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('raw_command_enabled', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('report_ai_enabled', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('report_ai_monthly_token_budget', '200000');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('report_delivery_enabled', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('report_retention_days', '400');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('report_schedules_enabled', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('report_share_enabled', '0');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('report_share_max_hours', '168');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('require_mfa_for_admins', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('restore_require_pre_backup', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('restore_verify_minutes', '20');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('security_feeds_enabled', '1');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('security_feed_timeout_seconds', '60');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('security_feed_versions_kept', '10');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('security_geo_min_ranges', '100000');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('session_absolute_timeout', '43200');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('session_idle_timeout', '3600');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('speedtest_duration', '10');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('speedtest_iperf_servers', 'iperf.he.net,bouygues.iperf.fr,speedtest.wtnet.de,iperf.par2.as49434.net');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('speedtest_ookla_terms_accepted_at', '');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('speedtest_ookla_terms_accepted_by', '');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('speedtest_streams', '16');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('telemetry_retention_days', '90');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('update_ha_settle_minutes', '10');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('update_ring_soak_hours', '24');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('vpn_probe_rate_firewall_per_hour', '20');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('vpn_probe_rate_user_per_hour', '30');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('vpn_ra_idle_days', '14');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('vpn_stale_minutes', '30');
INSERT IGNORE INTO `settings` (`name`, `value`) VALUES ('window_update_min_minutes', '20');

-- -----------------------------------------------------------------------------
-- Migration baseline: everything above already includes these migrations.
-- -----------------------------------------------------------------------------
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0001_agent_auth_and_audit.sql', 'f80ca876af0c51cd96f194f709f740abdeb0c43b6f025b11f1846160a7c8bac2');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0002_backup_integrity.sql', 'c30840f642aafffdd2405b992ed08b9cef3ff40fa3ba276f720502ecd32bd09f');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0003_structured_commands.sql', 'b97872931cec66d3db0a5c5fc20d834b8e4455cd89f2755df66ec49204054b70');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0004_separate_agent_credentials.sql', '0a1a35b3b113ee0bdfb50619af8a4b00bf36b99bb361d15f32f0f1f3fb2ba723');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0005_widen_secret_columns.sql', '42ea8c6f3f39cf819b6aa94607ce38f7512ac655912a6bdc69c6e7805a85f30f');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0006_tunnel_session_ownership.sql', '8129bc2c4ad4b2aa091262e3ddee720c80c257c3bc95c24e0dd9985485b36908');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0007_msp_staff_roles.sql', '147c8b5dc79dcd1d2a7dd9a6af965ad3dfdb36b1eb4d01c517d6084b7056e4c6');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0008_customers_and_sites.sql', '9520e7aff9ccb06c6d0aa2cd3413fca4795270bdb7a7a6789090dc065e0dee97');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0009_config_drift.sql', '4d84e54b198b68efc4be5ec91aa2f7d74a6a863bbe6ac5cd23e56251ec985d3e');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0010_firewall_health.sql', '15180ee905ef49a0c2068c069dd4b66139e5514b1cdd94a3b4415c01748dd8dc');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0011_incidents_and_maintenance.sql', '9d0596ce56ffe4bffaa395c2851ff88356b09c0d682c8dc5e599b5e82cf7f570');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0012_fleet_updates_and_bulk.sql', 'fcbd12b55cf6c91cd7b369ac38c974bc0d85dcf61dcda2cb79435a864cfb1a37');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0013_restore_jobs.sql', '1ffa7bca039af5b5a2ccb1d480d6a3b96977a91a92f9f92f8323ef8c1a433135');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0014_backup_retention_days.sql', '2e7845a7eda30945a8648c1c21332210a8dad26405e0a07f0b41f4b06e4a2645');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0015_revalidate_firewall_fks.sql', 'f57077af8160a137ee1022ff7d95850f89bd5e28391e132dc74f393a7fdfc504');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0016_backup_fileless_grace.sql', '6d54729a8c6a08f95836bafeefe2f56da3ccdf933cc91f1befa2e3f448bb79c8');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0017_drop_license_subsystem.sql', 'ec1cb9ab9ffa27824ceb898e40613e6f3ff724aa6448c26e5fbebc3f7fcacab9');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0018_real_scheduled_tasks.sql', 'c673ca356685700b8803619caeab90af7b05c7eb7fb2cb01e3bf9fc0d4bf5563');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0019_telemetry_retention.sql', '832804ec892f6ad383e6b8d9b5cbeeb1a4807c512628e52edec9ee32d5825ed5');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0020_register_remaining_jobs.sql', '8c57efb12e5b256611203e29ad10fb2f14efb2d032a26e695c85b4735658cb3d');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0021_staged_agent_rollout.sql', 'd97ac44979ea6c3d7fc2ce527358dd41c8d041279dc02a12f459610565d48fc5');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0022_ai_scan_token_usage.sql', 'f3dd74b7a8c3bc0fc9390c37808001696e9ec87aa8d6ec03e3a528d8ce1fe96a');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0023_alert_policies.sql', 'd40b8cae7ab6569c5cb7325c255d620a1b30f6d68aedf314cf402b8b8c9ab986');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0024_platform_detection.sql', '9c5054a403304efc68247b741d6a9d572ec0a0b26ae0b5c15fbb2709db24205b');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0025_policy_templates.sql', 'fcb660742552c21b226ad85f937226524df05b074c36c32a769227c436191f3d');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0026_vpn_topology.sql', 'b1837e386caa15108d1bac9e8bd1d90542d67f0ef7d821696d6d028c5f7d244a');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0027_customer_reports.sql', '73459905779f50334c8788d92414c112cd46995457eab5cfd77dd25395590593');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0028_integrations.sql', '937b854f640c9460af123a2953bbbb110f104d6fe6661ca6217f600309709884');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0029_staff_customer_scopes.sql', '5ea3a294d544166deeb60203fa8d9cd3fac53e95e8cc53ef5f7670cd01cfcaa3');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0030_session_version.sql', '8662b107d4627045b1761872676946b1c8704140171c9c5e54d6c16dfa835c24');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0031_auto_reset_default_off.sql', '5076d067b73b939dbf4a5c7e6913d780ea17a381558cd57a284490c7c7596c8a');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0032_speedtest_accuracy.sql', '0678aafd71c5c18b9fa320fb46c3dfc7080765088ea1625e76d92fd89d4c07ce');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0033_speedtest_cpu_width.sql', '09da9c1742b02e1a82b4eeab6e549ee330a67d18b828071e3b8bf4204806d47c');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0034_speedtest_ookla.sql', '22fc6403a866c49c76826966e5b1f572eed7326e26728cf6b324587c439a97ce');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0035_customer_path_checks.sql', 'e6cb2bd7b9c9f714b78763115c8c3de7837fa01e0c7b3d4f7fe68259a29a8296');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0036_fleet_update_dispatch_job.sql', 'cb3a6686f14759af110c055c29212abfbfb51158b68d9b91749f182b1bec459b');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0037_agent_auth_secure_default.sql', 'f3745acfb9669d5b3cc4bfcd238cb3907ce0ed44b75cf83765f140cdf50a043a');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0038_agit8or_connect.sql', '98a27da5697ee680b032f246be282e0623e589b71e17e7feb712865b21d71f4a');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0039_connect_sync.sql', '5da03995e53a1830c38e65be0308cce6e9b5b736888ce6892d1239b288a4d791');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0040_security_feeds.sql', '8cd1f73e4d56e13db568051d04a970df7f8f7092bdb284fe017e9454f60804b3');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0041_security_reputation.sql', '53a7688662eb74352a7413c7a5c915a9daedc47a36a7b7533701651d243793ed');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0042_security_geoip.sql', '467e209afaa967364402c30f2dfb796fdeb6f96ac4baf60c7a18417d5bbaa98d');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0043_firewall_locations.sql', '13121a0a6df84d3f14aa31e6936369c73941860c34192d84cfed083eae304a7f');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0044_vpn_remote_access.sql', 'd6898845fffaa26f781b8d1b0c1b748acd11e7c8a6fa686fb7fa76ab0310bfd1');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0045_vpn_site_to_site.sql', '492fd065e49c0593a2f36da4584357eca84664882f48b29f19e432ce6e7b8d46');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0046_security_profiles.sql', '195452250b79b6b37eae50d3b87aa5ab54d6cde2fbae9ebe00e91a837c8fded8');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0047_emergency_blocking.sql', '1cb46533bd5b5c48631f38361015fcff36f3cd9a26b35e922b53e4bb0b42db90');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0048_exposure_scoring.sql', '277cfef1fb473e3f4c36f0d5f655b02d145ab2703868fc458c06c0bb3dd852a2');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0049_vpn_openvpn.sql', 'd456f9f285ad9ceea19b37bab49532fd2ed7451c61ce181230fa27deaffcbd50');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0050_vpn_ipsec.sql', '1170784ccf3ad649981d6cafcefc5804f4a088cfdb2a273110407d67e5ec565e');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0051_dashboard_layouts.sql', '379eff17c2d680e8680c4190535ab01e6537c7013acb8752bff46acb04417c9e');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0052_two_person_approval.sql', '8626c23085b602e403f300ee97362a62b96b7b677e7554b05fdc96c96738578f');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0053_block_telemetry.sql', '8d33b04b20e008203c0c2165a1dc6ffcfdefbbff2e4cc028b9c7eba034b09aa0');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0054_speedtest_sites.sql', '7b1894f366948ba16de63d9a18e7673e52b46710bea1b5f41810e0124aedf65e');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0055_totp_replay.sql', 'b1b706f1ab04402b07e4d1ddfb2a69c86c288037b8a0f8ce3f144c35c3834bbc');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0056_dashboard_telemetry.sql', '82368a9e85b86ce1eeeb545ba65701542108146f94fc26abd876e938957bf580');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0057_deployment_schedule.sql', '6a7d32c59c7a75cfd915c7c725e8a515f417671a945210131435dfd57c7fe94b');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0058_vpn_designs.sql', '360aee2988a65da7d7407fe100ba2a1563fc4b06cec316129c960a5e6d186e46');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0059_vpn_ipsec_remote_access.sql', '22536d1f1afd940a0aad1b007cc422647536b633698b8735ff3e6733b3d5fa5d');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0060_vpn_openvpn_site_to_site.sql', '8892beeb3b0461120d7d9ab5cb02a54e79e563aa69a6f7264863235a1eb0fb4e');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0062_connect_qc_responder.sql', '984a65f318fd88c3192c82039046323c00a42c3d74702209c3160eeabcadcf9d');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0063_tunnel_origin_tokens.sql', '4a18975bef6ebd46e60a6960f64e93ae50118b18048036b4b8cd018f70507ef5');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0064_vpn_design_ownership.sql', '77c3d227e4089753f73e26f884120d73e98e744c023611459c0ab4678b742d4f');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0065_emergency_unblock_confirmation.sql', '870d763ac0194b645b7fd84f9a896cef9f6bbae6e30dbaaf6e48e61319736ef7');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0066_vpn_hand_made_secrets.sql', '54002a8a5b39e42ce6657f52c1d39cc905c59d59d6bcf65d70e7a6c09211187b');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0067_firewall_vulnerable_packages.sql', '61c16202af1f232dd43c3bb9bc7fe5960c6c9ffef2b4f48072a6fc56eaa5cdf8');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0068_firewall_groups.sql', '28a95d00be042ba339b5fe3cb26abab764197b4593a69782e3d8f35c80566181');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0069_enrolment_proof.sql', '16d3c4b437a4d4b6f8e0bc8a64a8891c9729230b9117ccf672489de994fb4bfc');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0070_firewall_route_tables.sql', '279492442851679df521dc584c20864a2184fdf2175af177ec5ac313fdbb39bd');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0071_api_tokens.sql', 'ca1cf5c66f8f0c63dbe6a2089fdf93f275cb1dae658be31578a953c7bc475bc5');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0073_sso_oidc.sql', 'f38383f0bb70ac856db1a2a6e42d67af1d3ee30a7aa4bad1c04a8e3266bd8b13');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0074_api_write.sql', 'aef97426153dfce6b7167652d16204ae814ab0572f3768ebaaf70d1a798ed59a');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0076_firewall_acme_secrets.sql', '77f70f810f4b1669d5217b9976d0da7b0290ea5d9bb263ddf003b25f37a5cfcd');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0080_performance_indexes.sql', '482bc67c50350ccab16bacc6f68342d20e47b542363d4bc90ea57e72f67b86ca');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0081_window_updates.sql', 'c1eefb40dd28c35cb97ee45f79a8e30445fc09cb7402fdf24183f1dbf46607e5');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0082_cve_intel.sql', '848b01b8d1ebe8570ac442a1d504ef5e4817e55989b59ef8e78d0f6ae431bb89');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0083_policy_remove_deployments.sql', 'fb185ea7255d8d39c710ad641fdd86d48d4be7cb50cb1e2ce0acc4c3afbc79e0');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0084_connect_customer_directory.sql', '75decbf71dcc020bdef12754ce3c07eb6d95636c7e1e7491bcc22a52be0e1ef2');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0085_php_security_check.sql', '8f933f0c29f073bf6e789771593f29e2870ca1504d63e90a87c99ab30512477e');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0086_push_when_ready.sql', 'c7122392ee4bf4b4398cb2ffaedd2b17ef3057b8d28c408e3e0a429fec7c796b');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0087_exposure_auto_off.sql', '960476bd9b2168eb87ef44da0c57473018bb658cf3246b54978a9d48024baabb');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0088_m0nitor_connector.sql', '9eef3480f5da2903221386417f3af441bee73195b2baf3decc1921039ce72af5');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0089_customer_logins.sql', 'e1d415fd0b188011a915bb87cc671dbe59ceaab69e5f1312934da1e2add73fa7');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0090_sso_saml_ldap.sql', '5818783fc00554b0bf70c260e06a3455d0974476f6c6833cf17b7080ee0973b5');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0091_installation_posture.sql', '8e18854ec0bfb9b0a806b37cf995fabdbbc36f44eac47a3c0acf7cef12be2dff');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0092_retire_customer_portal.sql', 'ded5e14207c5b318c3df7bf890495cf07a40b0547402ab70b98bc3907b1baf4c');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0094_manager_recovery.sql', '1c3c74a3854c2e46e60aa6e678caa1164c8aca9c548070b2d244f620467660f9');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0095_onboarding_offboarding.sql', '1407a28f6c7c11ba87dfb00b3689ea02a08502c3c0310c1897912e790205de88');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0096_rule_intelligence.sql', 'c41cfb48332ce30c59478dad51ef874a26cd3b625e32ba0609283d26e395e4a2');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0097_rule_lifecycle.sql', '5bbf75e0b93b9b28aba083bb8c5b37e97a8baf41cbdf6bd099b5b51364a56abd');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0098_circuits_lifecycle.sql', '988d2ae8b5768585c7ae4d163d7ecbdf9e254712219a42b528c42e93eeafff90');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0099_incident_timeline_change_ownership.sql', '322f8240c20dd062f56607c60778fb0eddb91484d370a4c1e7a690ddc016592f');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0100_rule_metadata_section.sql', 'eac112848859d50bc0cce0983d4eef6c78ed80fe8cf4cdc538fab6765f48ed29');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('0101_update_completed_at.sql', '8be7c2e96fc7b94ea82f753a647dc4a055d33b3858a8ea87801c9f9a68836d20');
INSERT IGNORE INTO `schema_migrations` (`migration`, `checksum`) VALUES ('migration_v3.2.2_add_user_fields.sql', '30344d11a498e64663b68759ac283eb8ba00ba19c09dee0a9fb3f42a3f4304a1');
