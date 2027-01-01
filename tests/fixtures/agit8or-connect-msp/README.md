# msp-* contract test vectors

`msp-contracts.json` comes from agit8or-connect v1.3.0 (`test-vectors/msp-contracts.json`, commit
`b76e0a2c8a5b673f4f5dcbc0e8e0e1427f6d146d`). It is synthetic, test-only data.

One change: the `key` and `parent_key` digests are left out of the expected preview rows, because the secret scanner
takes a 64-digit value named "key" for a credential. They are still tested: each row's `review` digest covers both.

`tests/connect_sdk_units_test.php` runs every case through the vendored `Agit8or\Connect\Msp`. OPNManager does not
use these contracts yet. The tests cover the library code it ships.
