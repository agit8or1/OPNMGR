<?php
/**
 * PHPStan only (3.94.0): constants the application defines at runtime from .env or from the test bootstrap, declared
 * here so static analysis can resolve them. Values are placeholders; nothing executes this outside PHPStan.
 */
foreach (['DB_HOST' => 'localhost', 'DB_NAME' => 'opnsense_fw', 'DB_USER' => 'opnsense_user', 'DB_PASS' => '',
          'TEST_ROOT' => dirname(__DIR__, 2), 'AGENT_EMPTY_BODY_SHA256' => hash('sha256', '')] as $k => $v) {
    defined($k) || define($k, $v);
}
require_once dirname(__DIR__, 2) . '/inc/version.php';
