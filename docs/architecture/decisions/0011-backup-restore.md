# 0011. A backup says everything it holds, and a restore waits for a person

Status: accepted, 2026-12-25

## Decision

**One encrypted file per backup.** It holds every table from one snapshot, the root key, the configuration file and a signed manifest. Everything needed to come back is in it, and one key opens it.

**The host that writes backups cannot read them.** It has the public part of a recovery key. The secret part is kept elsewhere, whole or in shares of which several people have to bring some. The scheme is a hybrid of X25519 and ML-KEM-768 (HPKE, RFC 9180), because backups are kept for years.

**Forged backups are refused.** Whoever can write to the store and knows the public recovery key could leave a backup of an installation of their own, with their own administrator. The manifest is therefore signed with a key that follows from the root key, and a restore asks for the public part of that key.

**The server cannot make or read backups.** A separate command does it, with a database role (`datactl_backup`) that sees every row and can change none. The server's own role stays bound to one tenant at a time. Only `datactl start`, which runs everything as one user on one host, writes backups from the same process.

**A copy of the tables, not of the disk.** It works with managed PostgreSQL, moves between versions and architectures, and can be checked without a database. Installations that need to lose less than the time between two backups use the point-in-time recovery of their PostgreSQL in addition; the recovery key then protects the root key.

**A restore checks first, then writes in one transaction** into an empty database, with the schema that the backup came from. Then the newer schema steps run. References and audit trails are checked before the commit.

**A restored installation is held.** The backup does not know what happened after it: who was suspended, which token, grant or agent was revoked, which change was carried out, which policy was deployed. So the restore itself ends what is easily renewed and dangerous when wrong: sessions, API tokens, invitations, task grants, open approvals, queued messages. Changes that were under way are paused. While the installation is held

- only platform administrators can work in it,
- gateways keep the policy they have, which can be newer than the one in the backup, and can still deliver their records,
- no job runs except scans that a person starts, and no deadline passes.

An administrator looks at what the backup cannot know and releases it. If a gateway reports a bundle that the backup does not know, that has to be confirmed separately. Bundle numbers jump, because gateways refuse a bundle that is not newer than theirs. Deadlines of open cases move by the time that was lost.

**The audit trail continues and says where it broke.** The first record after a restore names the backup, its moment and the last number. When checkpoints that were kept outside the database prove that the trail had gone further, it says how far.

## Why

The usual way to lose data with backups is to find out during the emergency that the key was on the lost server, that a table was missing, or that the restored system at once acts on yesterday's knowledge. Each of those is a property of the design here, not of a runbook.

## Consequences

- Losing the recovery key means losing every backup. `datactl backup drill` finds out in time, and the console asks for a drill after a hundred days.
- A new table is in the backup without any change, because the tables come from the catalog. A test fails when the backup role cannot see one.
- The time a restore takes grows with the number of rows. It is measured at every drill and shown.
- Tables that would do harm or no good are left out and listed in the manifest.
