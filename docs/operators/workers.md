# Workers: read the sources of another site from there

Some sources cannot be reached from the server, or their content must not leave the place where it is. A **worker** runs at that place. It asks the server for work over HTTPS, reads the sources there, and sends back names, permissions and what was found. Nothing has to be open towards it.

| | Server reads the source | Workers of the site read it |
|---|---|---|
| Connections | From the server to the source | From the worker to the server, and from the worker to the source |
| Content | Read and classified on the server host, in memory | Read and classified on the worker's host, in memory. It is never sent: the protocol has no message for it |
| Credentials | Sealed in datactl, or kept on the server host | Kept on the worker's host (`file:/…`), or sealed in datactl and sent to the worker for the step that needs them |
| Reviewed changes | By the server | By the worker, only if whoever runs it allows that |

## Set it up

1. As an administrator with a second factor, open **Sites and workers** under **Sources** (`/sources/sites`). Add a site, choose **Workers at the site** and decide whether names should stay there before scanning anything. The equivalent API request for a site that shares names is

   ```
   POST /api/v1/sites
   {"name": "Lindau", "region": "de", "read_by": "workers", "detail": "full"}
   ```

2. Make an identity for the worker, of the kind *worker* and with the ID of the site. The token is shown once. Two workers can share an identity; give each host its own if you want to stop one without the other.

   ```
   POST /api/v1/services
   {"kind": "worker", "name": "Lindau 1", "site_id": "sit_…"}
   ```

3. On a host at the site, put the token into a file that only the worker's user can read, and start the worker:

   ```sh
   datactl worker --server https://datactl.example.com --token-file /etc/datactl/worker.token --allow db1.lindau.example:5432
   ```

   Add `--ca FILE` when a private authority signed the server's certificate. `GET /api/v1/workers` shows the worker as connected within a few seconds. [Below](#run-it-as-a-service) is how to run it as a service.

4. Add the source and choose the site. Name its credentials as files on the worker's host, for example `file:/etc/datactl/secrets/lindau-db`, so that datactl never holds them. Then check it: the check runs at the site.

Everything else works as for other sources: scans, schedules, who can reach what, cases and changes.

## What the server can and cannot ask for

The worker's host belongs to whoever runs the worker. These options limit what any answer of the server can make it do:

| Option | Effect |
|---|---|
| `--allow HOST:PORT` | Sources lead only there. `*.example.com:443`, `10.1.0.0/16:5432` and `HOST:*` work too. Repeat it for more. Without it, a source leads where its settings say |
| `--secrets DIR` | Credentials can only be named below these directories; `/etc/datactl/secrets` by default |
| `--folders DIR` | Sources of files can only read below these folders. Without it they read what the worker's user can read |
| `--allow-changes` | Reviewed and approved changes of permissions are carried out here. Without it the server gets an error that says so, and never sends the credentials for changes |
| `--slots N` | At most so many steps at the same time; 4 by default |
| `--names-key FILE` | Names stay at the site: see [below](#names-that-stay-at-the-site) |
| `--sent FILE` | A copy of every message to the server that says something, one on each line, to see what leaves this host. At most 128 MiB with `FILE.old` |

The server can ask a worker for these steps and no others: sign in, check, estimate, list objects, read permissions, read what changed since a place in a feed, read who used what, read labels, look at the content of objects and tell what was found, and, if allowed, look at, make or take back one reviewed change. A worker refuses a step that it does not know.

## Run it as a service

Every option can also be set in the environment: `DATACTL_WORKER_` and the name of the option in capitals with underscores, such as `DATACTL_WORKER_ALLOW_CHANGES=true`. Lists are separated by commas. The address of the server is `DATACTL_SERVER_URL`. An option on the command line wins.

**From the deb or rpm package.** Put the token into `/etc/datactl/worker.token` (owner root, group datactl, mode 0640) and the settings into `/etc/datactl/worker.env`, then:

```sh
systemctl enable --now datactl-worker
```

The unit cannot read home directories. Folders that sources read have to be readable for the user `datactl`.

**With Docker Compose.** The Compose bundle of a release holds `worker.yaml`. Put the token next to it as `worker.token`, readable for user 65532, then:

```sh
DATACTL_SERVER_URL=https://datactl.example.com docker compose -f worker.yaml up -d
```

**On Kubernetes.** The chart installs a worker alone, without a server and a database:

```sh
kubectl create secret generic worker-token --from-file=token=worker.token
helm install datactl-lindau datactl-VERSION.tgz --set server.enabled=false \
  --set worker.enabled=true --set worker.tokenSecret=worker-token \
  --set worker.serverUrl=https://datactl.example.com --set 'worker.allow={db1.lindau.example:5432}'
```

`worker.secrets.secretName` mounts credentials of sources, `worker.folders` mounts volumes for sources of files. The worker has no Service and no port.

**Is it working?** With `--health 127.0.0.1:8471` a worker answers on its own host, and only there. The unit, the Compose file and the chart turn this on.

```sh
datactl healthcheck --url http://127.0.0.1:8471/readyz
```

It is ready while the server gives it work, and says why when it does not: a wrong token, an authority it does not know, or a server that has not answered for two minutes. A server that is away is no reason to restart a worker; it goes on by itself.

## Names that stay at the site

Content never leaves a site. A name can say enough on its own: a folder called *Dismissals 2026*, a column *diagnosis*, the account of a person. A site can keep those too. Its workers then replace every name by a seal before anything leaves, and the server stores, shows and backs up only seals.

| Leaves the site readable | Leaves only as a seal |
|---|---|
| Kinds, sizes, numbers of rows, times, file formats, types of columns | Names and paths of objects, names of columns, comments |
| Classes and levels of what was found, how often, how sure, in which row or line | The field or document part it was found in, the explanation of a finding |
| Which permission somebody has (`SELECT`, owner, read), allowed or denied, that a condition applies | Who: names, addresses and numbers of people, groups and roles. The text of the condition |
| States and error codes, counts, the products and versions | What the source said in an error or a check, the name of the worker's host |

Equal names have equal seals. The server can therefore follow an object, a person or a group through all scans and answer who can reach what. Whoever reads its database sees the shape of the estate: how many folders, which of them contain which, that two tables have a column of the same name.

**Set it up** before the first scan:

1. At the site, make its key and copy it to every worker there. Keep one more copy at the site. Nobody can read the seals without it, and the server never gets it.

   ```sh
   datactl names new-key --out /etc/datactl/names.key
   ```

2. Add the site with `"detail": "opaque_names"`, and start its workers with `--names-key /etc/datactl/names.key`. A worker without the key gets no work from this site, and neither does one with another key; `datactl healthcheck` and the log of the worker say why.

**Read the names again**, at the site:

```sh
datactl names reveal --key /etc/datactl/names.key < page.txt      # a text, a copied page or an export; --json for JSON
datactl names seal --key /etc/datactl/names.key "Dismissals 2026" # what to look for in the console
```

**What it costs:**

- Only folders and files and PostgreSQL can be read this way now. For other kinds of sources, the answer to who can read what depends on names, such as patterns of keys in a bucket, and the server refuses them at such a site.
- Reviewed changes are not made there. Nobody at the server could read what they approve.
- What you type into a source is known to the server: its host, its database, the folder to read, patterns for what to leave out.
- Accounts of the site cannot be linked with people that the server knows from a directory. Accounts of several sources at the site with one address are still recognised as the same.
- The setting cannot be changed after the first scan, because every object would come back under another name. Add another site instead.
- A seal protects against everybody who reads the server, its database and its backups. It hides no structure: with enough knowledge of the site, somebody could guess common names from where they stand.

## Several workers, updates and failures

Start as many workers for a site as you like, on several hosts. Each step goes to one of them.

- **A worker disappears.** After 45 seconds without a sign the server takes its step back, and another worker goes on from the last checkpoint. A worker that is cut off gives its step up before that.
- **A change was under way.** It is carried to its end once it has begun. If its answer is lost, datactl looks at the source before it does anything else.
- **No worker is connected.** Scans wait and are tried again. The home page says which site nobody reads, and what datactl knows about its sources gets old visibly.
- **The server is away.** Workers ask again, up to every 30 seconds. Nothing is lost: a scan goes on from its checkpoint.
- **Updates.** Update the server first, then the workers, one after the other. An older worker keeps working and refuses only steps that it does not know. A worker of a newer protocol than the server is told so.

`GET /api/v1/workers` lists the workers with host, version, what they can read, whether they make changes, and when they were last heard.

## Move a source, or a site

Moving a source to a site with other readers needs its credentials again, and the check has to pass again: a stored credential is never handed to machines that it was not entered for. Letting workers read a site that the server used to read is a decision of an administrator with a second factor. From then on the server does not connect to these sources, and credentials that are kept in datactl travel to the workers of the site.

## Limits

- Logs of activity in folders or buckets, and the search for AI systems in files, are still read by the server only. For a source that workers read, use a feed that pushes, or counters.
- One listing of a source is read by one worker at a time.
- A worker needs about as much memory as the largest document that it may read, for each slot.


## Edit a site safely

Check who reads the site and whether names stay there before saving. Switching to workers changes where source credentials are used. The console checks the revision that was open when you started editing. If another administrator changed the site, reload and review their settings before trying again.

For an API update, copy the site's `revision` from `GET /api/v1/sites` into `if_revision` in the body of `PUT /api/v1/sites/{id}`. A mismatch returns HTTP 409 with code `conflict` and leaves the site unchanged. Changes in worker health or source counts do not invalidate this revision. Legacy requests without `if_revision` update unconditionally.
