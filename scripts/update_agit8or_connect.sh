#!/bin/sh
# Vendor the Agit8or Connect PHP SDK (php/src) and application catalog (catalog/) from an agit8or-connect
# checkout into lib/agit8or-connect/, and pin every file's SHA-256 in lib/agit8or-connect/PIN.json.
#
#   scripts/update_agit8or_connect.sh /path/to/agit8or-connect
#
# Run from a clean checkout of a reviewed upstream commit. tests/agit8or_connect_test.php fails if any
# vendored file differs from its pin, so a hand edit cannot slip in.
set -eu
SRC="${1:?usage: $0 /path/to/agit8or-connect}"
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$ROOT/lib/agit8or-connect"
[ -d "$SRC/php/src" ] && [ -f "$SRC/catalog/manifest.json" ] || { echo "not an agit8or-connect checkout: $SRC" >&2; exit 1; }
if [ -n "$(git -C "$SRC" status --porcelain -- php/src catalog)" ]; then
    echo "refusing: $SRC has uncommitted changes in php/src or catalog" >&2
    exit 1
fi
COMMIT=$(git -C "$SRC" rev-parse HEAD)
rm -rf "$DEST/src" "$DEST/catalog"
mkdir -p "$DEST"
cp -r "$SRC/php/src" "$DEST/src"
cp -r "$SRC/catalog" "$DEST/catalog"
cp "$SRC/LICENSE" "$DEST/LICENSE"
php -r '
$root = $argv[1]; $commit = $argv[2];
spl_autoload_register(function ($c) use ($root) { $p = "Agit8or\\Connect\\"; if (str_starts_with($c, $p)) { require $root . "/src/" . substr($c, strlen($p)) . ".php"; } });
$files = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) { $rel = substr($f->getPathname(), strlen($root) + 1); if ($rel !== "PIN.json" && $rel !== "autoload.php") { $files[$rel] = hash_file("sha256", $f->getPathname()); } }
ksort($files, SORT_STRING);
$m = \Agit8or\Connect\Json::decode(file_get_contents("$root/catalog/manifest.json"));
$pin = ["upstream" => "https://github.com/agit8or1/agit8or-connect", "commit" => $commit,
        "note" => "Vendored copy of php/src (PHP SDK) and catalog/ (application catalog). Update with scripts/update_agit8or_connect.sh; never edit in place. tests/agit8or_connect_test.php checks these hashes; tests/code_assurance_test.php checks that no other file is present.",
        "catalog_version" => $m["catalog_version"], "catalog_manifest_sha256" => \Agit8or\Connect\Catalog::manifestDigest($m), "files" => $files];
file_put_contents("$root/PIN.json", json_encode($pin, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
echo count($files) . " files pinned at $commit; catalog {$m["catalog_version"]}\n";
' "$DEST" "$COMMIT"
