# 0014. Observed activity and detection

Status: accepted, 2026-12-25

## Decision

**Evidence has a range.** A feed records how far it is known, and every answer about a time window says which parts have no evidence. "No events" and "cannot see events" are different states. A broken or silent feed opens a case.

**Events are written once.** A collector stores a batch of events and the position after it in one transaction. Each event has a key from the provider (session and line, request ID, event ID), stored as a digest and unique per source and time. Imports and pushes are deduplicated by event ID within their feed, whatever time they carry. Files are recognised by how they begin, not by name, so rotation by rename is followed and a file that vanishes unread is a gap.

**Nothing from a statement is kept.** The reader keeps words and quoted names, looks names up in the inventory and stores the identifiers it finds. A name that the inventory does not have is dropped, because a lexer that misreads an unusual string would otherwise store a value. Parse errors are fixed codes. This means an unknown table is "not in the inventory" and nothing more.

**Partitions are made by two database functions** that run as the schema owner, because only the owner of a table can add a partition. They take a table name from a fixed list and a month from a fixed range and delete no row. Every partition gets the same forced row security. The server stays unable to change the schema otherwise.

**Gateway decisions are not copied.** The timeline reads `decisions` and `activity` and merges them in order.

**Detection looks at each event once.** Events wait in `activity_pending`; a job takes them in time order, updates per-account daily totals and "last used" records, and raises alerts. Aggregates can be rebuilt from the stored activity. Comparisons need seven days of history, and say so when there is not enough. Alerts have stable keys, so reading a log again or rebuilding raises nothing twice. Detection is rules with numbers that a person can check, not a model.

**Alerts are cases.** Detections use the case queue with its people and deadlines. A case about use that happened is closed by a person: a later look cannot undo a read. A case about a blind feed closes on evidence.

## Alternatives

- *Keep the statement text, masked.* Masking that misses one form of literal leaks it forever. Not worth the convenience.
- *Read logs with SQL (`pg_read_file`, `log_fdw`).* Needs `pg_read_server_files` or superuser, which would let the scanning account read any file of the database server. The folder costs a log shipper and nothing at the database.
- *A statistical or learned baseline.* It cannot say "what would make it quiet" in words, and needs more history than most accounts have.
- *A queue of its own for events.* PostgreSQL is the only store. The numbers below show where that stops being comfortable.

## Consequences

- Attribution is as good as the log: without `pgaudit.log_relation` a statement over views or unqualified names can stay unresolved.
- A push feed trusts its sender about what happened. The signature proves who sent it, not that it is true.
- Baselines assume days with activity; a job that runs monthly never has enough history.
