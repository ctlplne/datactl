# Backup, restore and drills

A backup is one encrypted file with everything that datactl needs to come back: all tenants, sources with their credentials, findings, policies, cases, the audit trail, the root key and the configuration file. Writing one does not stop or slow the product.

You need four things: a recovery key, a place for the files, a schedule, and a drill that proves that it works.

## 1. Create a recovery key

```
datactl backup new-key --out keys --root-key-file /etc/datactl/root.key
```

| File | What to do with it |
|---|---|
| `recovery.key` | Opens every backup. Move it off this host, for example into a safe and into a password manager that does not depend on datactl. Nobody can replace a lost one. |
| `recovery.pub` | Stays on the host that writes backups. It cannot open anything. |
| `signer.pub` | Tells backups of your installation from forged ones. Keep it with the recovery key. |

To make sure that no single person can open a backup, split the key. Any three of these five people can restore together:

```
datactl backup new-key --out keys --shares 5 --need 3 --root-key-file /etc/datactl/root.key
```

Give `--recovery-key` more than once when creating backups if several independent keys should open them, for example one for the company and one for a service provider.

## 2. Write backups

**With `datactl start`:**

```
datactl start --backup-to /mnt/backup/datactl --recovery-key keys/recovery.pub --backup-every 15m
```

**With your own PostgreSQL**, run the command next to the server, from a timer or as a second container. It uses a database role that can read everything and change nothing. Allow it to sign in once, as an administrator of the database:

```
ALTER ROLE datactl_backup LOGIN PASSWORD '…';
```

```
datactl backup create --config /etc/datactl/datactl.yaml --database 'postgres://datactl_backup@db.example.com/datactl?sslmode=verify-full' --to /mnt/backup/datactl --recovery-key /etc/datactl/recovery.pub
```

The address can also come from `DATACTL_BACKUP_DATABASE_URL`. With `--every 15m` the command keeps running. Treat the credentials of `datactl_backup` like the backups themselves: whoever has them can read every tenant.

`--keep` deletes backups of this installation that are older than 30 days. The newest three always stay, whatever their age. Other files in the directory are not touched.

Put the directory on another system. datactl does not create it, because a missing directory usually means that a disk is not mounted. A backup that fails is tried again after a minute, then after two, four and so on, up to the regular distance.

### An object store instead of a directory

Every command that takes a place also takes `s3://bucket/prefix`, at AWS or at any store that speaks the same protocol:

```
datactl start --backup-to s3://company-backups/datactl --recovery-key keys/recovery.pub \
  --s3-endpoint https://store.example.com:9000 --s3-credentials /etc/datactl/backup-credentials
datactl backup list --to s3://company-backups/datactl --s3-endpoint https://store.example.com:9000
datactl restore s3://company-backups/datactl/datactl-….dbk --key recovery.key --signer signer.pub --data /var/lib/datactl
```

| Setting | Variable | Meaning |
|---|---|---|
| `--s3-endpoint` | `DATACTL_BACKUP_S3_ENDPOINT` | Address of the store. Leave it out for AWS. |
| `--s3-region` | `AWS_REGION` | Region of the bucket. |
| `--s3-credentials` | `DATACTL_BACKUP_S3_CREDENTIALS` | A file with `aws_access_key_id` and `aws_secret_access_key`, `instance` for the role of the machine, or `web-identity` for a Kubernetes service account. Without it the variables `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` count. |
| `--s3-ca` | `DATACTL_BACKUP_S3_CA` | The authority that signs the store's certificate, if it is a private one. |
| `--s3-lock` | `DATACTL_BACKUP_S3_LOCK` | For example `compliance:720h`: nobody can delete or replace a backup for 30 days, not even an administrator of the store. `governance:720h` leaves a way for selected people. The bucket has to be created with object lock. |
| `--s3-virtual-host` | `DATACTL_BACKUP_S3_VIRTUAL_HOST` | The bucket is part of the host name of the endpoint. |

datactl connects to this store and to nothing else for backups. A backup appears in the store when it is complete, the parts of an interrupted one are taken back, and a restore goes on where a broken connection stopped it.

The host that writes backups needs only these rights, so that somebody who takes it over cannot read or remove them:

```
{"Effect": "Allow", "Action": ["s3:PutObject", "s3:AbortMultipartUpload"], "Resource": "arn:aws:s3:::company-backups/datactl/*"}
```

With them, set `--keep 0` and let a rule of the bucket delete old backups. To list, check, restore and delete, add `s3:GetObject` and `s3:DeleteObject` on the objects and `s3:ListBucket` on the bucket, ideally for other credentials on another host. `s3:PutObjectRetention` is needed for `--s3-lock`.

If ransomware is a concern, use `--s3-lock`, or a bucket that keeps versions and credentials that cannot delete them. A directory on a server that this host can write to does not help.

The console shows the last backup, failures and drills, and tells platform administrators when a backup is older than a day.

**How much can be lost?** What happened since the last backup. A backup of a small installation takes seconds, so every five or fifteen minutes is reasonable. For large ones, use the point-in-time recovery of your PostgreSQL for the database and a daily datactl backup for the root key and as a second way back. After a point-in-time recovery the installation is not held by itself; see "What a restore cannot know" and check the same things.

## 3. Check and rehearse

```
datactl backup list --to /mnt/backup/datactl
datactl backup check FILE --key recovery.key --signer signer.pub
```

`check` opens the file completely, compares every table with the signed manifest, follows every audit trail and tries the root key. It needs no database.

```
datactl backup drill FILE --key recovery.key --signer signer.pub --database "$DATACTL_BACKUP_DATABASE_URL"
```

`drill` restores into a throwaway database on the host where you run it, starts datactl on the copy without any connection to the outside, checks that administrators can sign in and that every stored credential opens, reports how long it took and how old the data was, and removes the copy. With `--database` the console shows the result; for an installation of `datactl start` that runs on the same host, `--data` with its data directory does the same. Do it at least every three months, on another host than the server, with the people who hold the shares. The host has a readable copy of the data while the drill runs.

## 4. Restore

You need the file, the recovery key or enough shares, `signer.pub`, and an empty database. A restore never overwrites. The release of datactl must be the one that wrote the backup or a later one.

**For `datactl start`** on a new host:

```
datactl restore FILE --key recovery.key --signer signer.pub --data /var/lib/datactl
datactl start --data /var/lib/datactl
```

**For your own PostgreSQL**, as the owner of an empty database:

```
datactl restore FILE --share share-1 --share share-4 --share share-5 --signer signer.pub \
  --database 'postgres://datactl_owner@db.example.com/datactl?sslmode=verify-full' \
  --app-password-file app.password --root-key-file /etc/datactl/root.key --files /etc/datactl/restored
```

Add `--checkpoints DIR` if the server wrote audit checkpoints to another system (`checkpoints.dir`). The restore then tells you how many audit records are missing. Keep these files: a later evidence bundle declares the hole in the trail, and `datactl-verify --checkpoint` uses them to prove how large it is at least.

The whole file is checked before anything is written, and the data goes in as one transaction. If something is wrong, the database stays empty.

### What a restore cannot know

Everything after the moment of the backup is missing. The installation therefore comes back **held**:

- Only platform administrators can work. Everybody else is told that the installation is being checked.
- Gateways keep the policy they have. Their records are accepted.
- No change, message or scheduled scan starts, and no deadline passes.
- Sessions, API tokens, invitations, task grants, open approvals and queued messages have ended. Changes that were under way are paused.

Ready privacy downloads and open verification codes expire on restore. The review lists expired privacy downloads separately from evidence bundles. Confirm the requester’s identity again before issuing a replacement.

Sign in with your password and authenticator as before, open **Finish the restore** on the home page, and go through this list:

| Ask yourself | What to do |
|---|---|
| Was anybody suspended or offboarded since the backup? | Suspend them again. Until you release, they cannot get in. |
| Was an agent, gateway or service revoked since? | Revoke it again. |
| Was a policy deployed since? The page says so when a gateway has a newer one. | Deploy it again after the release, or accept that gateways go back to the older one. |
| Was a change at a provider carried out or taken back since? | Look at the provider. Paused changes read the live state before every step. |
| What does the data look like now? | Start a scan of the most important sources. Scans only read. |

Then **release** it. Gateways get new policy bundles, work continues, and the deadlines of open cases move by the time that was lost. The release and what you wrote about it are in the audit trail.

## If something goes wrong

| Message | Meaning and next step |
|---|---|
| `the file was not sealed for this recovery key` | Another key was used. `datactl backup list` shows the identifiers of the keys that open each file. |
| `the file is damaged or was changed` | Take another backup, and find out what happens in the store. |
| `the backup is signed by a key that you did not name` | It comes from another installation or somebody forged it. Compare it with `signer.pub`. `--any-signer` is for the case that you lost that file and know where the backup comes from. |
| `this database already holds datactl` | Give an empty database. |
| `this database role does not see every row` | Connect as `datactl_backup` or as the owner. The message names the tables. |
| `the backup comes from a newer release` | Install that release or a later one, then restore. |
| `shares … were given` | Ask more holders of shares. The message says how many are needed. |

What a file contains, bit by bit, is in [the format reference](../reference/backup-format.md).
