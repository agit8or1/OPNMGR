-- 0051_dashboard_layouts (3.103.0)
--
-- Customizable dashboard: per-user named layouts stored server-side, so a technician's dashboard follows them across
-- computers and browsers; administrator templates (versioned, assignable to roles, optionally locking widgets); and
-- per-user dashboard preferences (active layout, favourite firewalls, saved filters, NOC rotation).
--
-- Layouts hold presentation only: widget types from a fixed allowlist, grid positions and sizes, and small option
-- values validated against each widget's schema (inc/dashboard/layouts.php). Never data, HTML, scripts, URLs or
-- secrets. A saved layout grants nothing: every widget and filter is re-checked against the viewer's permissions and
-- customer scope whenever it is loaded.
--
-- The built-in default layout lives in code (inc/dashboard/registry.php) and cannot be deleted; users duplicate it.
-- revision guards against two browser tabs overwriting each other (optimistic concurrency).
--
-- Idempotent: safe to re-run.

CREATE TABLE IF NOT EXISTS dashboard_layouts (
    id                  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id             INT NOT NULL,
    name                VARCHAR(64) NOT NULL,
    layout_json         MEDIUMTEXT NOT NULL COMMENT '{"lg":[{id,type,x,y,w,h,config}],"sm":[...]|null}',
    settings_json       TEXT NOT NULL COMMENT 'refresh, density, summary cards, filters, map view',
    schema_version      SMALLINT NOT NULL DEFAULT 1,
    revision            INT NOT NULL DEFAULT 1,
    is_default          TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'the layout opened when the dashboard loads',
    source_template_id  INT NULL COMMENT 'template this copy was made from; locked widgets are enforced',
    source_template_version INT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_user_name (user_id, name),
    KEY idx_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS dashboard_templates (
    id                  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name                VARCHAR(64) NOT NULL,
    description         VARCHAR(255) NOT NULL DEFAULT '',
    layout_json         MEDIUMTEXT NOT NULL,
    settings_json       TEXT NOT NULL,
    locked_json         TEXT NOT NULL COMMENT 'widget instance ids whose position, size and presence are locked in copies',
    schema_version      SMALLINT NOT NULL DEFAULT 1,
    version             INT NOT NULL DEFAULT 1,
    roles               VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'comma-separated roles this template is the starting layout for',
    new_user_default    TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'starting layout for roles without an assigned template',
    created_by          VARCHAR(64) NULL,
    updated_by          VARCHAR(64) NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS dashboard_template_versions (
    id                  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    template_id         INT NOT NULL,
    version             INT NOT NULL,
    name                VARCHAR(64) NOT NULL,
    description         VARCHAR(255) NOT NULL DEFAULT '',
    layout_json         MEDIUMTEXT NOT NULL,
    settings_json       TEXT NOT NULL,
    locked_json         TEXT NOT NULL,
    roles               VARCHAR(255) NOT NULL DEFAULT '',
    created_by          VARCHAR(64) NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_template_version (template_id, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS dashboard_user_prefs (
    user_id             INT NOT NULL PRIMARY KEY,
    prefs_json          TEXT NOT NULL COMMENT 'filter presets, NOC rotation and display options',
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS dashboard_favorites (
    user_id             INT NOT NULL,
    firewall_id         INT NOT NULL,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, firewall_id),
    KEY idx_firewall (firewall_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- Map tiles: settings rows dashboard_map_tile_url / dashboard_map_attribution (empty = OpenStreetMap, as before).
