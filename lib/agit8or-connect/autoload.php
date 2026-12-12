<?php
// PSR-4 loader for the vendored Agit8or Connect PHP SDK (namespace Agit8or\Connect). Not part of PIN.json's
// upstream files: it is OPNManager's own glue.
spl_autoload_register(static function (string $class): void {
    $prefix = 'Agit8or\\Connect\\';
    if (strncmp($class, $prefix, strlen($prefix)) === 0) {
        $f = __DIR__ . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        if (is_file($f)) {
            require $f;
        }
    }
});
