# 0017. A rank that shows its parts, reviews that go through the change contract, and events from the database

Status: accepted, 2026-12-26

## Decision

**Exposure.** `internal/exposure` ranks data objects by a weighted sum of named factors, multiplied by a factor for sensitivity and volume. Weights are whole numbers from 0 to 1000 and versioned. A factor that is unknown counts as 1. A confirmed challenge removes one factor only while the factor is not larger than when it was confirmed. So more reach never ranks lower, an approval never ranks higher, and losing knowledge never ranks lower. The facts are stored with each rank, so new weights are previewed and explained without reading any source. Ranking runs per source in batches and evaluates access once for all objects that get the same answer.

**Access reviews.** `internal/reviews` asks about one account and one object at a time. A campaign never writes at a source. Removals become proposals of the change contract ([0009](0009-change-contract.md)), one for each source, and a removal is left out when it would end an access that was kept or not decided. "Removed" needs permissions read after the change.

**Events.** The outbox had writers and no reader. It becomes the source of the export. Triggers write one row in the transaction of the change to the audit, decisions, case history, change history and findings, only while some stream wants that class. The Go code that wrote topics to the outbox is removed: nothing read them, and the audit has the same facts.

Readers order rows by the writing transaction and a sequence number and take only transactions below the oldest running one. A row is deleted when every stream has passed it and it is a week old, or when it is older than 30 days or beyond 500,000 rows for an organisation. Loss is counted on the stream. A restore gives waiting rows new transaction numbers.

## Why

- A single number without its parts cannot be checked or argued with.
- Reading events from the existing tables with a time as the position loses rows that commit late or that arrive late from a gateway, and misses changes in place. A counter that writers take under a lock keeps the order but makes every writer of an organisation wait, and can deadlock with the lock of the audit chain.
- Writing from triggers means that no new code path can forget to write an event.

## Consequences

- A long write transaction anywhere in the database server delays the export until it ends. The delay is visible as lag.
- The order is the order in which transactions started to write, not the order of commit.
- Ranks change when a source is read, when a person decides something and once a day. Between those times they can be behind.
- The rank of an object does not include permissions that datactl does not read, such as IAM policies for S3. The access view names them.
