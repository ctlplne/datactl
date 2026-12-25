# 0007. Cryptographic boundary

Status: accepted, 2026-12-25

## Decision

All cryptographic operations go through `internal/crypto`. It uses the Go standard library and `golang.org/x/crypto` for Argon2id.

- Signatures: Ed25519 with key IDs, validity ranges and explicit purposes (audit, policy bundle, grant, webhook receipt). A key is never used for two purposes.
- Encryption at rest of secrets: AES-256-GCM with a random nonce and the record identity as associated data. Data keys are wrapped by a key-encryption key that the customer supplies from a file, environment or external key service.
- Passwords: Argon2id with recorded parameters, upgraded on login.
- Tokens: 256-bit random values, stored only as SHA-256 hashes.
- Lookup of sensitive values: HMAC-SHA-256 with a per-tenant key, never a bare hash.

## Why

One small package can be reviewed, tested and, if a customer requires it, replaced by an HSM or FIPS-validated provider without touching the rest of the code.

## Consequences

- An architecture test fails when another product package imports a cryptographic primitive.
- Algorithm identifiers are stored with every artifact so that they can be changed later.
