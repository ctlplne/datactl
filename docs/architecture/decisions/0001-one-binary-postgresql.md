# 0001. One Go binary, PostgreSQL and an embedded console

Status: accepted, 2026-12-25

## Decision

Ship one Go binary with subcommands for every product role, store all state in PostgreSQL 15 or newer, and embed a TypeScript console. Evidence verification is a separate small binary built from the standard library only, so that an auditor can review and trust it on its own.

Work that needs isolation runs as a child process of the same binary (document parsing) or as a separate deployment of the same binary (workers, gateways). Queues, leases and the outbox live in PostgreSQL.

## Why

- A regulated customer has to review, patch, back up and restore what we ship. One binary and one database keep that list short.
- PostgreSQL gives row-level security, transactional outbox and queues, `SKIP LOCKED` leasing and point-in-time recovery. A separate broker would add a second consistency and backup problem.
- The same roles and protocols run in the small and the distributed layout, so an evaluation can grow into production.

## Consequences

- Queue throughput is bounded by PostgreSQL. Measure before adding a broker; the threshold and the measurement must be recorded here first.
- The gateway must work without the database. It uses signed bundles and a local spool.
- Large analytical queries over decision history use partitioning and rollups, not a second datastore.
