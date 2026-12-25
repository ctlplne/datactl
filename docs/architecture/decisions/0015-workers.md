# 0015. Workers of other sites

Status: accepted, 2026-12-26

## Decision

The server keeps the orchestration of every scan, check and change, and every write to the database. What touches a source is one of fourteen steps with typed input and output (`internal/remote/wire.go`). For a site that its workers read, the server puts a step into a table, a worker of the site takes it over HTTPS, carries it out and sends the result in frames. To the rest of the product it looks like any other connector session.

- **No content on the way.** No step returns content. Looking into objects happens in the worker, with the rules of the organisation, and its result is the same type as in the server: classes, counts, places, confidence.
- **At most once.** A step is given to one worker once. If the worker is lost, the step is lost, and the job that needed it goes on from its last checkpoint. A change whose answer is lost counts as uncertain, as with a provider that does not answer.
- **The worker's operator decides.** Where sources may lead, which files and folders they may use and whether changes are made are options of the worker. The server cannot widen them.
- **Least credentials.** A step comes with the credentials that it needs. The account for changes is never sent for a step that reads. References are resolved on the worker's host.
- **Any server answers any worker.** Steps and frames pass through two unlogged tables for seconds, so the server that waits and the one that the worker talks to may differ. Notifications of the database wake both. After a crash of the database the steps count as lost.

## Why

The first design let a worker run whole jobs and write their results through an interface. That needs a second copy of the job logic, with its locks, checkpoints and rules for partial results, on the far side of an unreliable line, and a new interface for every kind of job. A step is small, has no state, and every feature that uses a session works at a remote site at once.

Raw access to a source through a tunnel would be simpler still. Content would then pass through the server, which is what a site with workers is meant to avoid.

## Consequences

- A step costs two round trips and a few writes to the database. Steps are therefore large: a hundred objects are looked at in one.
- The server waits for a step with one goroutine and no database connection. Scans of other sites have a queue of their own.
- A connector that gains a new ability needs a step for it. Until then a session at another site says that it cannot do it (`connector.As`).
- What workers send is untrusted input: frames are bounded, results must belong to the objects that were asked about, and texts are cleaned where they are stored.
