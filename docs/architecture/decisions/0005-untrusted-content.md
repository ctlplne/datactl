# 0005. Parsing untrusted content

Status: accepted, 2026-12-25

## Decision

Document parsing runs in a child process of the same binary. The parent streams the file through a pipe and receives bounded segments. The child gets no network, no credentials, a clean environment, a memory limit and a deadline, and on Linux an additional kernel sandbox where available. Parsers respect `parse.Limits` for size, depth, entries and decompression ratio. External references in documents are never followed.

A failure is reported as partial, unsupported, encrypted or corrupt. It is never reported as clean.

## Why

Files from shared drives and mailboxes are hostile input. A parser bug should cost one file, not the worker's credentials.

## Consequences

- The parser interface streams segments, so a large file does not need to fit in memory.
- Macros and scripts are treated as text and never executed.
- Optional OCR and speech recognition run as separate local programs behind the same limits.
