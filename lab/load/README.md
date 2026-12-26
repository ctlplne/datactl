# The load harness

`datactl-lab load run` builds an invented company, installs a `datactl` binary, puts it under the load of a small site and writes what it measured. It is part of the lab and never part of the product.

```sh
go build -o bin/ ./cmd/datactl ./cmd/datactl-lab

# The small site: hours, some gigabytes of disk.
bin/datactl-lab load run --product bin/datactl --postgres-bin /usr/lib/postgresql/16/bin --work /tmp/load

# For development: the same code, smaller.
bin/datactl-lab load run --product bin/datactl --postgres-bin "$PGBIN" --work /tmp/load --objects 2000 --rows 20000 --minutes 1
```

For a development measurement, select phases after the initial scan with `--phases api,gateway --minutes 3 --api-seconds 120`. The choices are `verify` (compare the inventory and permissions with the fixture), `scan` (unchanged and changed rescans), `api`, `gateway` and `gateway-with-scan`. The default `all` runs every phase. A value of zero for `--api-seconds` selects ten seconds per minute, with a minimum of twenty seconds and a maximum of five minutes.

The summary labels a partial run and `size.phases` lists the selected phases in JSON. `complete` and `pass` refer only to the selected work. A partial run cannot qualify the small site.

`--metadata-only` connects the sources to read names and permissions and no content. It tries every phase of the harness in minutes on a slow machine, checks no findings and marks the result.

It needs `minio`, `mc`, `initdb` and `pg_ctl`. The numbers that count come from the workflow [`small-site.yml`](../../.github/workflows/small-site.yml), which runs on the machine that the targets are stated for. A run on a busy laptop only shows that the harness works.

## The company

| | |
|---|---|
| Objects | 100,000 by default in one bucket of a MinIO server: text, CSV, JSON, mail, DOCX, XLSX, PDF, zip archives, copies, encrypted, damaged and unreadable files. A median of a few kilobytes with a long tail; about one object in 8,000 is longer than the 8 MiB that the product reads by default. About 2 to 3 GB |
| Accounts | 120 users of the store (fewer for a small set) in groups that read top folders. The account that scans may list one folder and not read it |
| Database | 1,000,000 rows in fourteen tables of a shop, its support desk and its payroll, with 40 logins in four roles |
| Sensitive values | Invented. Addresses end in `.example`, telephone numbers are from ranges reserved for fiction, and card, account and identity numbers are made at run time with correct check digits |

The same seed gives the same bytes. What is true about every object and column is known to the harness and never given to the product. `datactl-lab load generate --out DIR` writes the objects and their truth to a folder.

## The work

1. One complete scan of the store and of the database.
2. The same again with nothing changed.
3. One percent of the objects is edited, added, renamed or deleted, then another scan.
4. Twenty people ask the console's API for views, one a second each.
5. A gateway gets 50 requests of 4 KiB a second for 30 minutes, for a model stand-in that waits 40 ms.
6. The same again while a second source over the same bucket, which was never read, is scanned completely.

## What is checked

The run fails when one of these does not hold: the listed objects and their states equal the truth; findings per judged class have a recall and a precision of at least 0.98; every table column has the judged classes that it holds; the readers of 200 objects and tables equal the accounts that may read them; the second scan reads no content; the changed scan finds exactly the changes and reads exactly their bytes; no view fails, every scheduled gateway request reaches the model exactly once, the application receives the expected answer and the control plane has exactly one record each for the submission and response. Missing or invalid deliveries have no successful latency sample. A run with no successful samples reports errors and omits latency percentiles.

The classes judged are email addresses, telephone numbers, US social security numbers, card numbers and IBANs. Findings of other classes are counted and not judged.

## Measurement protocol

The current protocol is `small-site/v2`. The model reconstructs every 4 KiB prompt from its run and request number. The model still waits 40 ms and gives the same business answer. Its response ID now carries the request marker, which adds a few bytes to the answer. The client checks that ID and the answer text. It rejects an answer for a different request. Each scheduled request must match one pair of forwarded, enforced decisions in the control plane. The submission request ID identifies the operation. The reply must belong to that operation and appear later on the same tenant, gateway copy and application subject. Other operations may interleave. Each decision must name its own distinct request. The model's prompt digest and size and the application's decision header, answer digest and size are compared with the actual releases. The release status must be forwarded with numeric HTTP status 200. Neither the chain digest nor the digest of inspected input proves what left the gateway. Duplicate complete pairs are ambiguous and excluded from latency samples.

Older results keep their original commit and protocol. For example, revision `a7a9174` used a fixed model response ID and accepted any successful HTTP response. Revision `318a28b` checked the answer text. Neither measured the current receipt and timing protocol. Repeat the complete workload before comparing these measurements.

## Targets

They were fixed before the first measurement. The exit status and `pass` describe the execution and its functional checks. Read `small_site.verdict` separately. A missed latency objective remains a miss even if the workload completed successfully.

The reference workload uses seed 1, 100,000 objects and 1,000,000 database rows, all phases with content inspection, 20 users for 300 seconds, and 50 requests per second for 30 minutes in each gateway phase. The verdict covers the measured objectives for this workload. Check the machine, storage, isolation and commit separately. No result from this harness qualifies a regional or enterprise deployment.

| Verdict | Meaning |
|---|---|
| `not_evaluated` | The workload differs from the reference, including a short, partial or metadata-only run |
| `incomplete` | The run was interrupted or required evidence was missing, duplicated or inconsistent |
| `invalid` | The measurements were present but a functional check or phase failed |
| `missed` | A complete, functionally valid run missed one or more targets |
| `met` | A complete, functionally valid run met every listed target |

The required evidence includes all 18 console views, 6,000 scheduled API requests, 90,000 scheduled requests per gateway phase, both record checks and actual scan overlap. A complete run also needs per-view sample counts, zero API and gateway errors, API p95 and p99, gateway p95 and p99 for each timing component, source and database counters, scan and queue drain durations, bytes skipped, change counts, resource samples, cost estimates and the object counts behind each judged class. Check the reported share of overlap before comparing machines.

| Metric | Target |
|---|---|
| `api.<view>.p95` | below 2,000 ms |
| `gateway.alone.added.p99`, `gateway.with_scan.added.p99` | below 50 ms |
| `scan.unchanged.content_bytes_read_again` | below 1 byte |

## The result

`result.json` and `summary.md` are written to `WORK/out`, or to `--out`, after every phase. A run that is cut short has `complete: false` and says what it measured until then.

`result.json` has `schema` 1. Fields and metric names are only added.

| Field | Meaning |
|---|---|
| `complete`, `pass` | the run reached its end; and every check and phase held |
| `small_site` | `protocol`, `reference_workload`, `measurements_complete`, `verdict`, `missing` evidence and `missed` targets |
| `small_site.summary` | worst view p95, worst added gateway p99 and minimum recall and precision for objects by class. Present only for a complete, functionally valid reference measurement, including a missed target |
| `commit`, `product`, `machine`, `size` | what was measured, where, and how large |
| `data`, `tables` | totals of the objects and the truth of the tables |
| `phases[]` | name, start, seconds, load average at both ends, per role (`server`, `gateway`, `postgres`) sample count, peak and median memory, processor seconds, and what the object store served |
| `metrics[]` | `id`, `value`, `unit`, `how`, and for a target `target`, `limit` and `met` |
| `checks[]` | `id`, `pass`, `detail` |
| `cost` | per 100,000 objects and per million decisions, with the assumptions |

The summary takes the highest p95 across the 18 views and the highest added p99 across the two gateway phases. Each judged class has counts of expected, detected and unexpected objects. The ratios exclude partially read objects and measure whether a class was found on an object. They cannot establish how many individual seeded values were found. A separate value-level measurement is required for that claim.

## How things are measured

- **Latency** is taken from every single request. A request starts on a fixed schedule whether or not earlier ones came back, and is timed from the moment at which it was due. The report preserves the values used to check latency and quality limits, including measurements close to a threshold.
- **Added time** of the gateway is that total minus the time that the stand-in measured for itself. It includes the queue, the network, the decision, the durable record and the inspection of the answer. `queue` is the part from due to sent.
- **Scan overlap** is the intersection of the worker's execution interval with the scheduled traffic window, divided by that window. It excludes time the scan spent queued and work after traffic stopped.
- **Record delivery** is measured from the last request completion, even if an earlier request finished last. The harness polls the control plane as soon as traffic ends, while the concurrent scan may still be running. Gateway phase duration and resource usage include this polling. The `records_verified` metric counts matched forwarded decisions, two for each valid request. The additional `operations_verified` metric counts the distinct joined exchanges. Older results without that count do not establish an operation-level match. The `records_complete_seconds` metric is published only for a complete set of matched records observed within three minutes. Polling samples are up to 200 ms apart plus query time.
- **Source load and bytes** are counted by a proxy between `datactl` and the object store.
- **Memory** is sampled every half second over a process and what it started: the server with its parser processes, the gateway, and PostgreSQL. On Linux the harness uses proportional set size when available and resident size otherwise. On macOS it is the resident size, which counts shared pages of PostgreSQL several times.
- **Processor time** is read the same way. On Linux the sampled counters include children collected by the parent. On macOS the figures omit most parser processes once they exit. A measured role needs at least two samples in the phase to establish a CPU interval.
- **Cost** estimates use the full scan and the verified decision count for the gateway running alone. The report omits estimates if this traffic fails delivery or receipt checks, required processor samples are missing, or database growth is unavailable. The estimates describe resource use, with no price or larger-site extrapolation.
- **Database size** is `pg_database_size`, without the write-ahead log.

## What it does not measure

Several servers or gateway copies, providers over a real network, OCR, streamed answers, MCP and file traffic under load, a database of more than one schema of this size, and anything above the small site.
