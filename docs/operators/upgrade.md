# Upgrade datactl

An upgrade replaces the programs and applies new schema steps. It keeps your data, your keys and your settings. Before you start, write a backup you can open ([backup.md](backup.md)), and read the release notes of the version you move to. Check the download as described in [install.md](install.md#check-a-download-by-hand).

Schema steps only move forward. A server that finds a database from a newer release refuses to start, and a release whose schema steps differ from what the database recorded refuses to start with the message "migration … was changed after it was applied". If you meet that message, restore the release you came from; do not edit the database. Rehearsal builds made before the backup work are not upgradable to later ones for this reason.

## Archive and `install.sh`

Stop datactl (Ctrl-C, or stop the process that runs it), then run the new installer against the new files:

```sh
sh install.sh --from . --yes
datactl start
```

The installer replaces the programs, removes files the new release no longer has, and does not touch the data directory. `datactl start` applies the schema steps at its first start; its log lists each step.

## Deb and rpm

```sh
sudo dpkg -i datactl_0.1.0~rehearsal.3-1_amd64.deb
sudo rpm -U datactl-0.1.0-0.rehearsal.3.x86_64.rpm
```

`/var/lib/datactl` and `/etc/datactl` are kept; files in `/etc/datactl` that you changed are kept (the rpm leaves the new version beside it as `.rpmnew`, `dpkg` asks). A service that was running is restarted with the new program, and applies schema steps as it starts. A service that was not running stays off. If the new release fails to start, systemd stops trying after five attempts; read `journalctl -u datactl`.

## Compose

```sh
docker load -i datactl_0.1.0-rehearsal.3_image_oci.tar
tar -xzf datactl_0.1.0-rehearsal.3_compose.tar.gz
cd datactl_0.1.0-rehearsal.3_compose
docker compose -p datactl up -d --wait
```

Use the project name of your installation (`docker compose ls`; the default is `datactl`) so that the new files find the old volumes. The volumes stay. The `migrate` container applies schema steps before the server starts. Remove the old image afterwards with `docker rmi datactl:OLD`.

## Helm

```sh
helm upgrade datactl ./datactl-0.1.0-rehearsal.3.tgz --namespace datactl --reuse-values
```

The generated root key and passwords are kept. The server pod's init container applies schema steps before the server starts. With more than one server replica, scale to one for the upgrade.

## Go back

Data from a newer release cannot be read by an older program. To go back, install the old release on a new host or an empty data directory and restore the backup you made before the upgrade ([backup.md](backup.md)).
