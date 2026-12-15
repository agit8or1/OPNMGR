-- 0063_tunnel_origin_tokens (security.tunnel_origin)
--
-- When a separate tunnel origin is configured (setting tunnel_origin_url), a firewall's web UI is served from that
-- origin instead of the manager's own, so script in the firewall UI can never reach the manager's session or pages.
-- The manager hands the signed-in operator over with a one-time token (kind 'handoff', 60 seconds); redeeming it on
-- the tunnel origin sets a host-only cookie whose hash is stored here (kind 'grant', valid while the tunnel session
-- is). Only hashes are stored. Idempotent.

CREATE TABLE IF NOT EXISTS tunnel_origin_tokens (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    kind         ENUM('handoff', 'grant') NOT NULL,
    token_hash   CHAR(64) NOT NULL,
    session_id   INT NOT NULL,
    user_id      INT NOT NULL,
    next_path    VARCHAR(1024) NOT NULL DEFAULT '',
    expires_at   DATETIME NOT NULL,
    used_at      DATETIME NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_tunnel_origin_token (token_hash),
    KEY idx_tunnel_origin_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
