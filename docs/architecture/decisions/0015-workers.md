# 0015. Workers of other sites

Status: accepted, 2026-12-26

## Decision

The server keeps the orchestration of every scan, check and change, and every write to the database. What touches a source is one of fourteen steps with typed input and output (`internal/remote/wire.go`). For a site that its workers read, the server puts a step into a table, a worker of the site takes it over HTTPS, carries it out and sends the result in frames. To the rest of the product it looks like any other connector session.

- **No content on the way.** No step returns content. Looking into objects happens in the worker, with the rules of the organisation, and its result is the same type as in the server: classes, counts, places, confidence.
- **At most once.** A step is given to one worker once. If the worker is lost, the step is lost, and the job that needed it goes on from its last checkpoint. A change whose answer is lost counts as uncertain, as with a provider that does not answer.
- **The worker's operator decides.** Where sources may lead, which files and folders they may use and whether changes are made are options of the worker. The server cannot widen them.
- **Least credentials.** A step comes with the credentials that it needs. The account for changes is never sent for a step that reads. References are resolved on the worker's host.
- **Any server answers any worker.** Steps and frames pass through two unlogged tables for seconds, so the server that waits and the one that the worker talks to may differ. Notifications of the database wake both. After a crash of the database the steps count as lost.

**Names can stay.** The operator of a site can give its workers a key that the server never gets. A worker then seals every field of an answer that can name something, and opens the seals that a step brings back. A seal is deterministic (HMAC-SHA-256 as a synthetic IV for AES-256 in counter mode, `internal/crypto/names.go`), so the server compares seals where it compares names, and no worker keeps a table. The rule is the reverse of a filter: a field is sealed unless `internal/remote/veil.go` lets it through, and a test fills every field of the protocol and compares what still reads the same with a list. Seals are allowed only for kinds of sources whose access answers were shown to be the same with and without them.

## Why

The first design let a worker run whole jobs and write their results through an interface. That needs a second copy of the job logic, with its locks, checkpoints and rules for partial results, on the far side of an unreliable line, and a new interface for every kind of job. A step is small, has no state, and every feature that uses a session works at a remote site at once.

Raw access to a source through a tunnel would be simpler still. Content would then pass through the server, which is what a site with workers is meant to avoid.

For names, random identifiers with a table at the site would hide more: equal names would not look equal. The table would have to be shared by all workers of a site, backed up and never lost, and a step could not be repeated by another worker without it. Leaving names out altogether would make the inventory useless for the site itself.

## Consequences

- Equal seals show that names are equal, and the tree of a source shows. The operator page says so.
- A step costs two round trips and a few writes to the database. Steps are therefore large: a hundred objects are looked at in one.
- The server waits for a step with one goroutine and no database connection. Scans of other sites have a queue of their own.
- A connector that gains a new ability needs a step for it. Until then a session at another site says that it cannot do it (`connector.As`).
- What workers send is untrusted input: frames are bounded, results must belong to the objects that were asked about, and texts are cleaned where they are stored.
