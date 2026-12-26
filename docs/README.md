# datactl documentation

No release of datactl exists. The pages describe the source tree. What has been tried, and against what, is in the [support matrix](reference/support-matrix.md). Some operator pages name console screens that are not built yet; [findings](../qualification/findings.yaml) lists them.

## Operator

Installs and runs datactl.

| Page | Use it to |
|---|---|
| [Install](operators/install.md), [without a network](operators/install-offline.md) | Put datactl on a host, Docker or Kubernetes. The builds are rehearsals. |
| [Upgrade](operators/upgrade.md), [uninstall](operators/uninstall.md) | Change or remove an installation |
| [Backups](operators/backup.md) | Back up, check, rehearse and restore |
| [Workers](operators/workers.md) | Read the sources of another site from there, without sending their content |
| [Secrets](operators/secrets.md) | Keep credentials in datactl or on the host |
| [Keys](operators/keys.md) | Replace the root key and the signing keys, and what to do when one was stolen |
| [What datactl can read](reference/file-formats.md) | Know which files are inspected, and what is reported when one is not |
| [Scanning local files](reference/scan-output.md) | Use `datactl scan`, its exit codes, finding states and JSON output |
| [Notifications](operators/notifications.md) | Set up mail, webhooks, chat and paging |
| [Leaving](operators/leaving.md) | Export everything and clean up at the sources |
| Sources: [PostgreSQL](operators/sources/postgresql.md), [MySQL and MariaDB](operators/sources/mysql.md), [MongoDB](operators/sources/mongodb.md), [Redis and Valkey](operators/sources/redis.md), [S3](operators/sources/s3.md), [files](operators/sources/files.md), [directories](operators/sources/directories.md), [Azure](operators/sources/azureblob.md), [Google Cloud Storage](operators/sources/gcs.md) | Connect a source with the least privilege |
| [Data flows](architecture/data-flows.md) | See what leaves which host |

## Security analyst and owner of data

| Page | Use it to |
|---|---|
| [Cases](operators/cases.md) | Understand what opens a case, who is asked and what closes it |
| [Privacy requests](operators/privacy.md) | Answer people who ask about their data, with legal holds |
| [Ownership](operators/ownership.md) | Ask and accept responsibility for data |
| [Changes](operators/changes.md) | Remove a permission with review, and take it back |

Cases and ownership have no console screen today. They are reached through the [API](../api/openapi.json).

## Auditor

| Page | Use it to |
|---|---|
| [Evidence](operators/evidence.md) | Export a bundle and verify it offline |
| [Evidence format](reference/evidence-format.md) | Write your own verifier |
| [Export format](reference/export-format.md), [backup format](reference/backup-format.md) | Read what datactl writes without datactl |
| [Capability ledger](../qualification/capabilities.yaml), [scorecard](../qualification/scorecard.md) | See what is proven and how |

## Developer

| Page | Use it to |
|---|---|
| [Working rules](../AGENTS.md) | Follow the rules that tests enforce |
| [Architecture overview](architecture/overview.md), [data flows](architecture/data-flows.md) | Understand the parts |
| [Tenancy](architecture/tenancy.md), [dependencies](architecture/dependencies.md) | Change the database or add a module |
| [Decisions](architecture/decisions/) | Know why: one binary, row security, policy, jobs, untrusted content, evidence, cryptography, sovereignty, changes, cases, backup |
| [Lab documents](../lab/documents/README.md) | Measure classification |
| [Roadmap](../ROADMAP.md) | Pick up open work |
| [Licensing](legal/licensing.md) | Know that no licence is granted yet |
