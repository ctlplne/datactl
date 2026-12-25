# 0004. Domain events, outbox and jobs in PostgreSQL

Status: accepted, 2026-12-25

## Decision

A state change, its audit event, its domain event and any outbox message commit in one transaction. Workers claim jobs with `FOR UPDATE SKIP LOCKED`, a lease deadline and a fencing token. A job result is accepted only with the current fencing token. Commands accept an idempotency key: the same key with the same request returns the stored result, and the same key with a different request is refused.

External effects follow the change contract. After a timeout the executor observes the provider before it retries. Each effect has a stable operation identity that is sent to the provider where the provider supports one.

Projections for the console are rebuilt from committed rows. Replaying history never sends a message, performs a transfer or uses an old approval.

## Why

Security products lose trust when they repeat a revocation, resend a notice or forget one after a crash. A single transaction boundary with explicit unknown states makes these failures visible and recoverable.

## Consequences

- Fair scheduling between tenants is part of the claim query.
- Queue age and lease expiry are exported metrics with alerts.
- Tables with high churn (jobs, decisions) are partitioned or compacted; this is measured in the scale tests.
