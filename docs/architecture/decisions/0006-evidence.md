# 0006. Audit chain and evidence bundles

Status: accepted, 2026-12-25

## Decision

Each tenant has an append-only audit log. Every event stores a sequence number and the SHA-256 hash of its canonical content combined with the previous hash. The runtime role can insert and read events and cannot update or delete them. Signed checkpoints (Ed25519) cover ranges and can be copied to a customer location outside datactl.

An evidence bundle is a ZIP with a manifest, canonical JSON records, checkpoint signatures and declared gaps. `datactl-verify` checks it offline with a key the auditor obtained separately. The verifier uses only the Go standard library and shares no code with the server.

## Why

An auditor needs to detect changed, missing or reordered records without trusting our database or our server.

## Consequences

- A valid signature proves integrity and origin inside the trust model. It does not prove that an unobserved event never happened, and reports say so.
- Records contain opaque references instead of personal values, so they can be kept when personal data must be erased.
- Key history is part of the bundle. Losing the signing key does not invalidate old evidence.
