# 0016. A privacy request acts only on what a second person saw

Status: accepted, 2026-12-26

## Decision

`internal/privacy` handles requests of individuals about their data, and legal holds.

**Ask the sources.** The inventory says which objects can hold identifiers. datactl then reads them with the scanning account, just in time. Values stay in memory. What is stored is where a record is, a keyed hash that recognises it again, and codes for why it may be the person's. There is no index of personal values.

**A name is not a person.** A record is taken without a person only when an address or customer number is the same and nothing but a phone number speaks against it. Everything else waits for a decision. A record that an unfinished request of somebody else holds waits too. The code of an identity check goes only to an address that such a record holds.

**Approval covers content.** The digest covers the records, the gaps in the search, the identity checks, the holds and, for a disclosure, the exact content after blacking out. It is computed again at approval and when the package is built. Whoever shaped the request cannot approve it.

**Deletion is a task.** No connector can remove or change one record under the change contract, so people do it, and datactl looks again. A connector that can do exactly this can later execute a task through `internal/changes`.

**A hold wins**, and shows. It is applied again whenever a task is reported, a hold changes and time passes.

**Keep little.** What requesters said is sealed and deleted after a time. Keyed hashes remain while datactl watches for the data to come back, and then go too. A package is sealed with a key that follows from its link and code, so the database alone does not open it.

## Why

The harm of a privacy process is done by the wrong match, by data about third parties in an export, by deleting what had to be kept, and by calling a claim a fact. Each step above is there for one of them. A permanent index of who appears where would be the most sensitive thing in the product, so there is none.

## Consequences

- A search costs a full read of the objects that can hold identifiers, and is bounded. What exceeds a bound is reported as partial.
- A record is recognised by its identifying columns and keys. A record that returns with other ones is new.
- Reviewing and approving read the sources again, so a source that does not answer stops them.
- The recognition of other people in text is incomplete. A person has to read what is handed over.
