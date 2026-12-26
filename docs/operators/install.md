# Install datactl

This page takes you from a blank machine to the first sign-in by four routes: a program archive with an installer script, a Debian or RPM package, Docker Compose, and Helm. Pick one. For a machine without a network, read [Install without a network](install-offline.md) after this page.

**Rehearsal builds.** Nothing of datactl is published yet. The release files you can build today are a rehearsal: they are signed with a throwaway key that the build creates, and the installer says so every time. The steps are the real ones. The licence terms are not approved yet; the packages carry [`legal/licensing.md`](../legal/licensing.md) as it is and no `LICENSE` file. The examples below use the rehearsal version `0.1.0-rehearsal.2`; use the version you have.

## What you need

| | Single host (`datactl start`) | Compose | Helm |
|---|---|---|---|
| Operating system | Linux or macOS, amd64 or arm64 | Docker with Compose v2 | Kubernetes 1.25 or newer, Helm 3 |
| Memory | 2 GiB free, 4 GiB comfortable | 2 GiB | 1 GiB for the server, more for a database |
| Disk | 100 MiB for the programs, 1 GiB for a start, then it grows with what you scan | 300 MiB for the images, volumes grow | a volume of 10 GiB for the bundled database |
| Database | A private PostgreSQL 16 that datactl starts for you, inside its data directory | `postgres:16`, started by the compose file | the bundled pod, or your own PostgreSQL 15 or newer |

Ports:

| Port | What | Reachable from |
|---|---|---|
| 8470 | Console and API | this host only, until you give it TLS |
| 8480 | The gateway built into the server | this host only |
| none | The private PostgreSQL of `datactl start` | a Unix socket inside the data directory; no network port |
| 5432 outbound | Your own PostgreSQL, when you use one | from the server to the database |

datactl makes no other connection than the ones you configure: no update check, no telemetry. See [data flows](../architecture/overview.md).

## Check a download by hand

Do this before you run anything, with a key you received over a different path than the download (a message, a printed page, a signed email). A key that sits next to the files proves nothing.

The release has a signed manifest, `datactl_<version>_manifest.txt`, with the SHA-256 and size of every file, and its signature `…manifest.txt.sig`. The signature is Ed25519 over the text `datactl/release-manifest/v1`, a zero byte, and the exact bytes of the manifest.

With standard tools (OpenSSL 3 or newer; the OpenSSL 1.x and LibreSSL of older systems cannot check Ed25519, use the next option):

```sh
V=0.1.0-rehearsal.2
KEY=BASE64-PART-OF-THE-KEY-YOU-WERE-GIVEN      # the text after ed25519:release-manifest:
sha256sum --ignore-missing -c datactl_${V}_SHA256SUMS
{ printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$KEY" | base64 -d; } | openssl pkey -pubin -inform DER -out release-key.pem
{ printf 'datactl/release-manifest/v1\000'; cat datactl_${V}_manifest.txt; } > message
base64 -d < datactl_${V}_manifest.txt.sig > manifest.sig.bin
openssl pkeyutl -verify -pubin -inkey release-key.pem -rawin -in message -sigfile manifest.sig.bin
```

`Signature Verified Successfully` means the manifest is the one that the key holder signed. `datactl_<version>_SHA256SUMS` is listed in the manifest, so the first command checks files against a signed list. To check every file against the manifest itself:

```sh
grep '^artifact: ' datactl_${V}_manifest.txt | while read -r _ sum size name; do [ -f "$name" ] && echo "$sum  $name" | sha256sum -c -; done
```

With the checker that ships with the release (no OpenSSL needed, any platform):

```sh
./datactl-verify-release_${V}_linux_arm64 --key 'ed25519:release-manifest:BASE64' --manifest datactl_${V}_manifest.txt
```

It prints `valid` and exits 0, or says what does not match and exits 1. On macOS use `shasum -a 256` instead of `sha256sum`.

## Route 1: archive and `install.sh`

Changes on your machine: it copies programs to `bin/`, the bundled PostgreSQL archive and sample configuration to `share/datactl/`, documents to `share/doc/datactl/`, and a list of what it installed to `share/datactl/install-manifest`. It creates no user, opens no port, starts nothing. `--prefix` defaults to `/usr/local` as root and `$HOME/.local` otherwise.

```sh
sh install.sh --from . --dry-run      # check everything, change nothing
sh install.sh --from .                # asks once, then installs
```

Without a copy of the files, point it at the web directory that holds them (`curl` or `wget` needed):

```sh
sh install.sh --url https://downloads.example.com/datactl/0.1.0-rehearsal.2/
```

Before it changes anything it prints what it will do, checks that the checker program has the SHA-256 pinned in the script, checks the manifest signature with the pinned key, and checks size and SHA-256 of the archive. Only then does it unpack. A damaged, truncated, replaced or wrongly signed download stops it with nothing written. Running it again says "already installed". A newer release replaces the old files and removes files that the new release no longer has.

Start it as a normal user, not as root (the bundled PostgreSQL refuses to run as root):

```sh
datactl start
```

The first start takes about half a minute: it unpacks PostgreSQL, creates the database and applies the schema. It prints the address. Run `datactl setup-code` in a second, private terminal as the same user (see [First sign-in](#first-sign-in)). Your data goes to `$XDG_DATA_HOME/datactl` or `~/.local/share/datactl`; `--data` changes it. Stop it with Ctrl-C.

## Route 2: Debian, Ubuntu, Fedora, Rocky and AlmaLinux packages

Changes: programs in `/usr/bin`, the bundled PostgreSQL archive and documents in `/usr/share`, systemd units in `/usr/lib/systemd/system`, settings in `/etc/datactl`, data in `/var/lib/datactl`, and two system users, `datactl` (the service) and `datactl-backup` (backups only). Nothing is started or enabled.

```sh
sudo dpkg -i datactl_0.1.0~rehearsal.2-1_amd64.deb         # Debian, Ubuntu
sudo rpm -i datactl-0.1.0-0.rehearsal.2.x86_64.rpm          # Fedora, Rocky, AlmaLinux, RHEL
```

The packages are not signed with a package key; their checksums are in the signed manifest, so check them first as above. Then:

```sh
sudo systemctl enable --now datactl
sudo -u datactl /usr/bin/datactl setup-code --data /var/lib/datactl
```

`datactl.service` runs everything on this host with the bundled PostgreSQL, as the user `datactl`, with the sandbox settings systemd offers (read-only system, private `/tmp`, no capabilities, no new privileges). Check it with `sudo systemd-analyze security datactl.service`.

For your own PostgreSQL use the server unit instead. Create the database and two roles (the owner needs `LOGIN CREATEROLE` and no more), then:

```sh
sudo cp /etc/datactl/server.env.example /etc/datactl/server.env
sudo chown root:datactl /etc/datactl/server.env && sudo chmod 640 /etc/datactl/server.env
sudo -u datactl sh -c 'umask 077; mkdir -p /var/lib/datactl/server; datactl root-key --out /var/lib/datactl/server/root.key'
# edit /etc/datactl/server.env: database addresses, public address, TLS files
sudo systemctl enable --now datactl-server
```

`datactl root-key --out FILE` creates the key (mode 0600, never replaces a file, prints nothing secret). Credentials for sources go to `/etc/datactl/secrets` ([secrets.md](secrets.md)).

The server refuses to listen on a non-loopback address without TLS or an `https` public address. A gateway is a separate unit (`datactl-gateway`) that starts when `/etc/datactl/gateway.token` exists. `datactl-server` and `datactl` exclude each other.

Backups: `datactl-backup.service` and its timer are installed and not enabled. See [Backups on this host](#backups-on-a-package-install) below.

Upgrade, removal and purge: [Upgrade](upgrade.md), [Uninstall](uninstall.md).

## Route 3: Docker Compose

Needs Docker with Compose v2. Nothing is pulled for datactl; the image is in the release as an archive. PostgreSQL comes from the image `postgres:16`, which Docker pulls from the public registry without a login if it is not there yet.

```sh
docker load -i datactl_0.1.0-rehearsal.2_image_oci.tar     # once; multi-architecture
tar -xzf datactl_0.1.0-rehearsal.2_compose.tar.gz
cd datactl_0.1.0-rehearsal.2_compose
docker compose up -d --wait
docker compose exec -T datactl /usr/local/bin/datactl setup-code --data /var/lib/datactl
```

Nothing to edit. The first start creates, in volumes: the database passwords, the root key and a private TLS certificate (a private authority and a server certificate for `localhost`). No password is in the compose file or the image. Containers: `init` (writes the secrets and exits), `postgres`, `migrate` (applies the schema, then exits), `datactl` (read-only root file system, user 65532, all capabilities dropped, no new privileges, health check). The console is at `https://localhost:8470`, bound to this host only. The browser warns about the certificate; either accept it for this first look or save the authority and trust it:

```sh
docker compose cp datactl:/config/tls/ca.pem datactl-ca.pem
```

Environment variables (or a `.env` file, see `.env.example`): `DATACTL_HOSTNAME` (the name people use; goes into the certificate), `DATACTL_PORT`, `DATACTL_BIND` (set `0.0.0.0` to listen for other computers), `DATACTL_GATEWAY_PORT`. The traffic between datactl and PostgreSQL stays on a Docker network without a route to the outside and is not encrypted.

The image has no shell and no package manager, and no certificate files. The program carries the public root authorities inside itself and uses them when the system has none, so HTTPS sources, webhooks and model APIs with public certificates work. The compose file does not set `SSL_CERT_FILE`; its health check names the private authority with `datactl healthcheck --ca`.

### Credentials for sources, and private authorities

Credentials that you keep outside datactl are files that sources name as `file:/etc/datactl/secrets/NAME`. Compose mounts the host directory in `DATACTL_SECRETS_DIR` there, read-only (without it, an empty volume). Read [Passwords and keys that datactl uses](secrets.md). In the chart, `server.secrets.secretName` and `gateway.secrets.secretName` mount a Secret at that path. The packages create `/etc/datactl/secrets` (root, group `datactl`, mode 0750).

To trust a private certificate authority, in order of preference:

1. Where the source has a setting for it (for example `sslrootcert` of a PostgreSQL source), give the file there. It applies to that source only and replaces nothing.
2. For the whole process, set `SSL_CERT_FILE` (one PEM file) or `SSL_CERT_DIR`. This **replaces** the roots of the system and the built-in public ones: the process then trusts only what is in that file, so include the public authorities you still need (for example append your authority to the bundle of your distribution).
3. `datactl healthcheck --ca FILE` and `datactl gateway --ca FILE` add one authority to the system and built-in roots for that one connection.

### Backups with Compose

```sh
docker volume create datactl-keys
docker run --rm --user 0:0 -v datactl_config:/config:ro -v datactl-keys:/keys --entrypoint /usr/local/bin/datactl datactl:0.1.0-rehearsal.2 backup new-key --out /keys --root-key-file /config/root.key
docker create --name datactl-keys-copy -v datactl-keys:/keys datactl:0.1.0-rehearsal.2 && mkdir keys && docker cp datactl-keys-copy:/keys/. keys/ && docker rm datactl-keys-copy
cp keys/recovery.pub recovery.pub
docker compose --profile backup up -d backup
```

Move `keys/recovery.key` and `keys/signer.pub` off this host. The `backup` service writes an encrypted backup every 15 minutes into the volume `backups` (or the directory in `DATACTL_BACKUP_DIR`) with the database role `datactl_backup`, whose sign-in the `migrate` step allows. See [backup.md](backup.md).

## Route 4: Helm

```sh
helm install datactl ./datactl-0.1.0-rehearsal.2.tgz --namespace datactl --create-namespace \
  --set publicUrl=https://datactl.example.com
kubectl --namespace datactl exec deploy/datactl-server -c server -- /usr/local/bin/datactl setup-code --data /var/lib/datactl
```

What it creates: a server Deployment, a bundled PostgreSQL StatefulSet with a volume (`database.mode=bundled`; use `--set database.mode=external --set database.external.existingSecret=NAME` for your own, with a Secret that has `url`, and `owner-url` and `app-password` when the chart should apply schema steps), Services, a Secret with a generated root key and generated passwords (kept when you remove the release), a service account without rights and without a mounted token, and network policies that close every pod and open only what each needs. Pods follow the restricted pod security profile. No Role, ClusterRole or webhook exists in the chart. A gateway is its own Deployment, off until you give it a token Secret (`--set gateway.enabled=true --set gateway.tokenSecret=NAME`). The server speaks plain HTTP inside the cluster unless you set `server.tls.secretName` (a Secret with `tls.crt`, `tls.key` and `ca.crt`); then probes use HTTPS, the gateway checks the certificate against `ca.crt`, and the ingress is told to use HTTPS to the backend. A gateway without it sends its token and fetches policy unencrypted across the cluster network, and the notes of the release say so; use a service mesh or this setting on purpose. The gateway keeps unsent decision records in its state directory: with `gateway.persistence.enabled` it runs as a StatefulSet with a claim per replica, otherwise those records are lost when a pod moves. `gateway.extraEnv` and `gateway.secrets.secretName` exist like for the server. The pods set `fsGroup`, so that Secret files are root-owned with mode 0440, which the program accepts for its key files.

`publicUrl` is the https address of your ingress or load balancer; datactl speaks plain HTTP inside the cluster and refuses to serve passwords unless that address is https. For a first look use `kubectl port-forward` as the chart notes say. A backup CronJob exists and is off (`backup.enabled`); it needs its own Secret, a ConfigMap with the public recovery key and a volume claim.

The chart is tested with `helm lint` and `helm template` (`go test ./packaging`). A run on a real cluster is described in the release notes of the rehearsal.

## First sign-in

The first server writes the one-time code to `setup-code` in its data directory. Treat it like an administrator password. Use the command above for your installation from a private terminal. If you used `datactl start --data DIR`, use the same `--data DIR` with `datactl setup-code`. The service account needs read access. Containers and pods require permission to execute a command in the server container. Anyone who can read the code can set up the first administrator. Keep the terminal and its output out of tickets and logs.

Open `/setup` at the server address and enter the code, company name, your name, email and a password of at least 12 characters. Enrol an authenticator when prompted. The server removes the file after setup. The code works once and expires after 24 hours. To replace an expired code, restart the unclaimed server and read its new file. When starting multiple replicas, claim one server before scaling out. Each restart of an unclaimed server replaces the code in PostgreSQL.

To do the same over the API (this is what the rehearsal does): `GET /api/v1/installation` shows `claim_open`; `POST /api/v1/installation/claim` with `code`, `company`, `name`, `email`, `password`.

## A gateway goes live in this order

A gateway refuses everything until its group has a policy, and says it is not ready, so that a new copy gets no traffic that it would only refuse. On a blank installation that is where every gateway starts. Do these in order:

1. **Identity.** In the console under People and access, Service identities, add an identity of the kind Gateway (or `POST /api/v1/services` with `"kind": "gateway"`). The token is shown once. Give it to the gateway as described for your layout below, and start it. It is running and not ready.
2. **A policy for its group** (`default`, unless you moved the gateway to another). One person writes it and proposes it, **another person** approves it, then it is deployed to the group. The built-in template "A first policy for a gateway" is made for this: ordinary work with approved places goes on, and secrets, restricted data and unreadable content do not leave. A tenant administrator cannot write or approve policies with that role alone: invite people with the roles Policy author and Independent approver.
3. **Ready.** Within a few seconds the gateway fetches the policy and `/readyz` answers 204.

`/readyz` says which step is missing:

| Answer of `datactl healthcheck --url http://127.0.0.1:8480/readyz` | Meaning |
|---|---|
| `not ready: no policy is deployed to this gateway group; every request is refused` | The gateway reaches the server. Step 2 is missing. |
| `not ready: no policy bundle yet` | It never got anything from the server: check the server address, the token and, with TLS, the authority (`--ca`). |

A request that reaches a gateway before that is refused with the code `policy_missing`.

| Layout | How it looks while waiting | How to see the reason | Does starting it block? |
|---|---|---|---|
| Kubernetes (chart) | gateway pods `0/1 Running`, readiness probe failing | `kubectl exec deploy/RELEASE-gateway -- /usr/local/bin/datactl healthcheck --url http://127.0.0.1:8480/readyz` | **Yes**: `helm upgrade --wait` that turns a gateway on waits until it times out, and with `--rollback-on-failure` (`--atomic` in Helm 3) the upgrade is then rolled back. Turn it on without `--wait`, deploy the policy, then `kubectl rollout status`. |
| Compose | there is no separate gateway container; the gateway built into the server listens on port 8480 and the health check of `datactl` asks the server, not the gateway | `curl http://127.0.0.1:8480/readyz` | No. `docker compose up --wait` succeeds on a blank installation. |
| systemd (`datactl-gateway`, and `datactl` with its built-in gateway) | the unit is `active` | `datactl healthcheck --url http://127.0.0.1:8481/readyz` (8480 for the built-in gateway) | No. The units are `Type=simple`: `systemctl start` returns at once. |

## Check that it runs

```sh
datactl healthcheck --url http://127.0.0.1:8470/readyz      # single host; exits 0 when ready
docker compose ps                                           # Compose: datactl is "healthy"
```

## Backups on a package install

The backup unit runs as its own user, `datactl-backup`, because it needs the root key and the credentials of the database role `datactl_backup`, which the server must never have. To turn it on for `datactl-server` with your own PostgreSQL:

```sh
sudo -u datactl-backup sh -c 'cd /tmp && datactl backup new-key --out /tmp/keys'   # or on another computer
sudo install -m 0644 recovery.pub /etc/datactl/recovery.pub
sudo install -o root -g datactl-backup -m 0640 /var/lib/datactl/server/root.key /etc/datactl/backup/root.key
sudo cp /etc/datactl/backup.env.example /etc/datactl/backup.env     # edit: the address of datactl_backup
sudo systemctl enable --now datactl-backup.timer
```

Move `recovery.key` off the host. Allow the role to sign in once, as an administrator of the database: `ALTER ROLE datactl_backup LOGIN PASSWORD '…';`. For `datactl.service` (bundled PostgreSQL) add `--backup-to /var/lib/datactl-backup --recovery-key /etc/datactl/recovery.pub` to `ExecStart` with `systemctl edit datactl`.

### Restore on a new host

After installing the same release or a newer one on the new host, with the files `recovery.key`, `signer.pub` and a backup file:

```sh
sudo -u datactl datactl restore datactl-XXXX.dbk --key recovery.key --signer signer.pub --data /var/lib/datactl
sudo systemctl enable --now datactl
```

The installation comes back held. Sign in with your old password and authenticator, go through **Finish the restore** on the home page and release it. See [backup.md](backup.md).

## Next

[Upgrade](upgrade.md) · [Uninstall](uninstall.md) · [Install without a network](install-offline.md) · [Backups](backup.md)
