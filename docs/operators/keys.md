# Keys and how to replace them

datactl uses few keys. This page says what each one protects, how to replace it on a schedule, and what to do when somebody else may have it.

| Key | Where it is | What it protects |
|---|---|---|
| Root key | A file on the server (`root.key` in the data directory, or `root_key_file`) | Wraps the data keys of every organisation. Without it nobody can open stored credentials |
| Data keys | In the database, wrapped by the root key | Stored credentials, authenticator secrets and signing keys of one organisation |
| Signing keys | In the database, sealed with a data key | Sign the audit checkpoints, evidence bundles, policy for gateways, and tasks of agents |
| Recovery key | With you, never on the server | Opens backups ([Backup](backup.md)) |
| Tokens of gateways, agents and people | Shown once; the database holds a digest | Who may call datactl |
| Certificates | Files that you give | TLS of the server, the gateways and their listeners |

## Signing keys

The console shows them under Audit, Signing keys. Each has a state:

- **active**: it signs now.
- **next**: it is published and starts later.
- **retired**: it signed until a moment. What it signed stays valid.
- **revoked**: nothing that it signed is to be trusted.

### Replace one on a schedule

```
POST /api/v1/audit/keys/rotate
{"purpose": "policy-bundle", "starts_in_hours": 24, "reason": "Every year"}
```

You need the permission `settings.manage` and a recent second factor. The new key is published at once and signs after the time that you gave. Use the time:

- `policy-bundle`: gateways that trusted the first keys they saw learn the new key by themselves. A gateway that was started with `--trust` does not: add the new public key to its file and restart it before the key starts. Otherwise it keeps its present policy and reports that it cannot verify the new one.
- `task-grant`: gateways get the key with their next policy bundle. Tasks that are under way go on.
- `evidence-manifest`, `audit-checkpoint`: give auditors the new public key by another path than the evidence. These may start at once (`starts_in_hours` 0).

One new key can wait at a time (`key_pending`).

### When somebody else may have one

```
POST /api/v1/audit/keys/{id}/revoke
{"reason": "The disk with the export was stolen."}
```

The next key starts at once; when none is waiting, a new one is made. Then:

| Key | What happens by itself | What you have to do |
|---|---|---|
| `policy-bundle` | Gateways get policy that the new key signed and drop the old key | Give the new key to gateways that were started with `--trust` |
| `task-grant` | Every task that began since that key started to sign ends | Give agents new tasks |
| `evidence-manifest` | Nothing | Tell the auditors to drop the key. Make bundles again that they still need |
| `audit-checkpoint` | The next checkpoint is signed with the new key | Compare the checkpoints that you kept outside datactl with the audit trail ([Evidence](evidence.md)) |

Other servers of the same installation stop using the key within 30 seconds.

A signing key can only be stolen by somebody who has both the database and the root key. When that is possible, replace the root key and the stored credentials too.

## The root key

Replacing it does not encrypt your data again. datactl opens each data key with the old root key and wraps it with the new one, in a moment.

On one server:

```sh
datactl root-key rotate --file /etc/datactl/root.key
```

For an installation of `datactl start` give `--data DIR` in place of `--file`. The command puts a new key into the place of the old one and keeps the old one as `root.key.old`. The running server does not notice. Then:

1. Restart datactl. It starts with both files, takes over the new key and writes to its log that it does not need the old one any more.
2. Make a backup, and keep a copy of the new root key in a safe place.
3. Note the new signer of backups that the command prints. Restores of new backups need it; older backups need the old one.
4. Delete `root.key.old`.

The command can be cut off anywhere and repeated. datactl does not start with a key that cannot open the database.

### Several servers with one database

They cannot all restart in the same moment, so every server has to know the new key before one of them uses it:

1. On one server: `datactl root-key rotate --prepare --file /etc/datactl/root.key`. It creates `root.key.next`.
2. Copy `root.key.next` beside the root key of every server, readable by datactl only. Restart them one after the other.
3. On every server: `datactl root-key rotate --file /etc/datactl/root.key`, then restart it. It uses the prepared key.
4. When all are restarted, delete `root.key.old` everywhere.

### Kubernetes

The root key is the entry `root.key` of a Secret. Add the new key as `root.key.next` and restart the pods. Then set `root.key` to the new key and `root.key.old` to the old one in one change, and restart again. When the log says that the old key is not needed any more, remove `root.key.old`.

### When somebody else may have the root key

The root key alone opens nothing. Together with a copy of the database or a backup it opens every stored credential. Replace the root key, then change the passwords and tokens of your sources, channels and routes at their systems and enter them again, revoke the signing keys, and delete copies of the database that are not needed.
