Quick Connect (agit8or-connect revision 1.1) test vectors, TEST-ONLY keys and nonces, used by
tests/connect_qc_responder_test.php to drive OPNManager's responder (qc_authorize review and qc_exchange).

Copied from the agit8or-connect repository, test-vectors/:
- qc-exchange.json   byte-identical (sha256 51c8a47d07efda39e2e7c497ae7ddb58d438ead7a5621a5bf56618eda54707d0)
- qc-transcript.json byte-identical (sha256 f5d922ab9d5a7136f5de361ae086211f81c4b5df355b1a6bfd2bdd393d7d262b)
- qc-invitation.json reduced to the members the suite uses (invitation, verification cases, state, origin,
  installation, now); the address and URL tables were dropped. Upstream file sha256
  280d192d160aad3a027d04a78d3241a25c40a4dcb90e535080dcd901b678e938.
