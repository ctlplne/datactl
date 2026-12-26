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

## Targets

They were fixed before the first measurement. A missed target is shown in the result and does not fail the run.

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
| `commit`, `product`, `machine`, `size` | what was measured, where, and how large |
| `data`, `tables` | totals of the objects and the truth of the tables |
| `phases[]` | name, start, seconds, load average at both ends, per role (`server`, `gateway`, `postgres`) peak and median memory and processor seconds, and what the object store served |
| `metrics[]` | `id`, `value`, `unit`, `how`, and for a target `target`, `limit` and `met` |
| `checks[]` | `id`, `pass`, `detail` |
| `cost` | per 100,000 objects and per million decisions, with the assumptions |

## How things are measured

- **Latency** is taken from every single request. A request starts on a fixed schedule whether or not earlier ones came back, and is timed from the moment at which it was due.
- **Added time** of the gateway is that total minus the time that the stand-in measured for itself. It includes the queue, the network, the decision, the durable record and the inspection of the answer. `queue` is the part from due to sent.
- **Source load and bytes** are counted by a proxy between `datactl` and the object store.
- **Memory** is sampled every half second over a process and what it started: the server with its parser processes, the gateway, and PostgreSQL. On Linux it is the proportional set size, so shared pages count once. On macOS it is the resident size, which counts shared pages of PostgreSQL several times.
- **Processor time** is read the same way. Linux includes processes that have ended; macOS does not, so a figure from macOS leaves out most parser processes.
- **Database size** is `pg_database_size`, without the write-ahead log.

## What it does not measure

Several servers or gateway copies, providers over a real network, OCR, streamed answers, MCP and file traffic under load, a database of more than one schema of this size, and anything above the small site.
