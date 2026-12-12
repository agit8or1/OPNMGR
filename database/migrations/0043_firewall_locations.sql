-- 0043_firewall_locations (3.90.1)
--
-- Firewall map locations follow the site or customer address (geocoded, cached) unless set manually; the WAN IP
-- geolocation is only the fallback. location_source records which one applies. Existing coordinates came from IP
-- geolocation, so they are marked 'geoip' and are replaced as soon as an address resolves.
--
-- Idempotent: safe to re-run.

ALTER TABLE firewalls
    ADD COLUMN IF NOT EXISTS location_source VARCHAR(16) NULL COMMENT 'manual | site | customer | geoip',
    ADD COLUMN IF NOT EXISTS location_label VARCHAR(255) NULL COMMENT 'Where the location came from (address found, or "set manually")';

UPDATE firewalls SET location_source = 'geoip' WHERE location_source IS NULL AND latitude IS NOT NULL AND latitude <> 0;

CREATE TABLE IF NOT EXISTS geocode_cache (
    address_hash  CHAR(64) NOT NULL PRIMARY KEY COMMENT 'sha256 of the normalised, lower-cased address',
    latitude      DECIMAL(10,7) NULL,
    longitude     DECIMAL(10,7) NULL,
    display_name  VARCHAR(255) NULL,
    status        ENUM('ok','not_found','error') NOT NULL,
    looked_up_at  DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO settings (name, value) VALUES ('address_geocoding_enabled', '1');
