# 0005. Parsing untrusted content

Status: accepted, 2026-12-25; changed 2026-12-26 to let small texts share a parser process and to read JSON in database values without one

## Decision

Document parsing runs in a child process of the same binary. The parent streams the file through a pipe and receives bounded segments. The child gets no network, no credentials, a clean environment, a memory limit and a deadline, and on Linux an additional kernel sandbox where available. Parsers respect `parse.Limits` for size, depth, entries and decompression ratio. External references in documents are never followed.

A failure is reported as partial, unsupported, encrypted or corrupt. It is never reported as clean.

### One process for several small texts

Starting a process costs far more than reading a small text, so a child may read several documents, one after another, under these rules:

- Only plain text, delimited text and JSON of at most 1 MiB. Archives, Office files, PDF, mail, markup, YAML, source code and every binary format get a process of their own. The child decides this from the content, not from the name.
- The documents of one child come from one reading of one source. They never cross a source or an organisation.
- A child ends after 100 documents or 32 MiB.
- Its answer is used only when it read the document to the end without any remark. After anything else (a limit, a partial or corrupt result, a crash, a timeout, an answer out of turn) it is killed, the document is read again by a process of its own, and that answer is the one that counts.

### JSON in database values

A value of a database column that holds JSON is read in the process that reads the table: the server or a worker. Only the JSON readers see it, built on the standard decoder. A value is at most 256 KiB, nested at most twelve deep, at most 100,000 segments and five seconds. A value that does not stay within this is classified as one piece of text.

## Why

Files from shared drives and mailboxes are hostile input. A parser bug should cost one file, not the worker's credentials.

## What the isolation guarantees

- A document of a complex format is parsed by a process that has read nothing before and reads nothing after. A defect in such a parser costs that one file.
- A text that shares a process shares it only with texts of the same source and organisation. A defect in the text or JSON reader that let one document take over the process could change what is found in later documents of that child, or show it their content; it still has no network, no credentials and no way to write. That is the price of sharing, and it is why only these three formats share.
- JSON in a column is the one kind of content that is parsed next to the credentials. It relies on the memory safety of Go and on the limits above, which tests and a fuzz test hold.

## Consequences

- The parser interface streams segments, so a large file does not need to fit in memory.
- Macros and scripts are treated as text and never executed.
- Optional OCR and speech recognition run as separate local programs behind the same limits.
