# ADR-0007: Secret handling and CA key storage

Status: accepted; keyring path conditional on prototype P3

## Decision

- A CA is generated per installation on first use of HTTPS interception. The
  private key is stored in the Secret Service keyring. Without a keyring, it is
  stored encrypted with an operator passphrase. Never plaintext on disk.
- Only the public certificate is exported. Aegis never installs trust silently.
- History keeps original values (testing needs them). Redaction applies at the
  exits: logs, exports, reports and agent responses.
- Secrets in memory use redacting, zeroising wrapper types.

## Consequences

A locked keyring blocks HTTPS interception until unlocked. Redaction is
best-effort.
