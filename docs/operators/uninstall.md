# Uninstall datactl

Removing the program and deleting your data are two separate decisions. Every route below keeps your data unless you say otherwise, and says what it deletes before it does.

**Before you delete data:** read [leaving.md](leaving.md) first: it has the complete export and the report of what stays at other systems, and both must be done before anything is deleted. The root key lives in the data directory. Without it nobody can open the stored credentials in a plain copy of the database. A backup made by `datactl backup create` holds its own copy of the root key and opens with the recovery key, so after deleting you still need the recovery key and a backup file ([backup.md](backup.md)). **What stays at other systems:** datactl does not undo anything at the systems it was connected to. Check, at each provider, for the read-only accounts, roles and access keys that you created for datactl, the separate account for approved changes, webhooks and notification addresses that point at datactl, and allow-list entries for this computer. The console lists them under Sources and Changes; look there first.

## Archive and `install.sh`

```sh
sh install.sh --uninstall --keep-data --dry-run          # list what would be removed
sh install.sh --uninstall --keep-data                    # remove the program, keep the data
sh install.sh --uninstall --delete-everything            # remove the program and the data
```

Without one of the two options it changes nothing and asks you to choose. The installer removes exactly the files named in `share/datactl/install-manifest`. `--delete-everything` shows the data directory and its size first, refuses a directory that does not look like a datactl data directory, refuses while datactl is still running on it, and asks for confirmation (`--yes` skips the question). `--data-dir` names the directory when it is not the default. At the end it lists what remains at providers.

## Deb

```sh
sudo apt remove datactl      # or: sudo dpkg -r datactl   keeps /var/lib/datactl, /etc/datactl and the users
sudo apt purge datactl       # or: sudo dpkg -P datactl   deletes them
```

`purge` prints what it deletes: `/var/lib/datactl`, `/var/lib/datactl-backup`, `/etc/datactl`, and the users `datactl` and `datactl-backup`, and says that the root key goes with them. Services are stopped when the package is removed.

## Rpm

```sh
sudo rpm -e datactl
```

keeps `/var/lib/datactl`, `/etc/datactl` and the users, and prints the command that deletes them:

```sh
sudo rm -rf /var/lib/datactl /var/lib/datactl-backup /etc/datactl && sudo userdel datactl && sudo userdel datactl-backup
```

## Compose

```sh
docker compose down          # stops and removes the containers; the volumes stay
docker compose down -v       # also deletes the volumes: database, root key, certificate, backups
```

Both commands only touch the compose project they run in. `-v` is the point of no return. The image stays until you run `docker rmi datactl:VERSION`.

## Helm

```sh
helm uninstall datactl --namespace datactl
```

The root key Secret, the generated passwords and the database volume are kept on purpose. To delete everything:

```sh
kubectl --namespace datactl delete secret datactl-root-key datactl-db
kubectl --namespace datactl delete pvc -l app.kubernetes.io/instance=datactl
```
