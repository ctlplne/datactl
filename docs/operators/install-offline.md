# Install without a network

The offline bundle is one file, `datactl_<version>_offline.tar`, with everything for both routes: programs for four platforms, deb and rpm packages, container image archives, the Compose file, the Helm chart, the signed manifest and its signature, the public key, the checksum file, `install.sh` and the documents. Nothing is fetched at install time: `datactl start` finds its PostgreSQL archive next to the program, the images are archives, the schema is in the program. A rehearsal build runs the whole path with networking denied.

## On a computer with a network

Download the bundle, `datactl_<version>_offline_manifest.txt` and its `.sig`. Check the bundle (see [install.md](install.md#check-a-download-by-hand); the checker works on the second manifest the same way):

```sh
./datactl-verify-release_0.1.0-rehearsal.2_linux_amd64 --key 'ed25519:release-manifest:BASE64' --manifest datactl_0.1.0-rehearsal.2_offline_manifest.txt
```

If you do not have a checker yet, use the OpenSSL commands of the main page on the `…_offline_manifest.txt` pair. Carry the three files and the key (typed or printed, not from the same disk) to the other computer.

## On the computer without a network

```sh
tar -xf datactl_0.1.0-rehearsal.2_offline.tar
cd datactl_0.1.0-rehearsal.2_offline
./datactl-verify-release_0.1.0-rehearsal.2_linux_amd64 --key 'ed25519:release-manifest:BASE64' --manifest datactl_0.1.0-rehearsal.2_manifest.txt
```

Every file in the directory is checked against the signed manifest. Then choose a route:

```sh
sh install.sh --from . --prefix "$HOME/.local"      # archive: runs with the bundled PostgreSQL
sudo dpkg -i datactl_0.1.0~rehearsal.2-1_amd64.deb   # Debian, Ubuntu
sudo rpm -i datactl-0.1.0-0.rehearsal.2.x86_64.rpm   # Fedora, Rocky, AlmaLinux
docker load -i datactl_0.1.0-rehearsal.2_image_oci.tar && tar -xzf datactl_0.1.0-rehearsal.2_compose.tar.gz   # Compose
```

`install.sh --from .` never contacts a network, and says so before it starts. For Compose, the PostgreSQL image is not made by datactl. The compose file names it by tag and digest (`deploy/postgres.image`), and a digest reference does not survive `docker save` and `docker load`. Load the archive (`docker load -i postgres-16-*.tar`, in the bundle when it was built with `DIST_OFFLINE_EXTRA`) and tell Compose to use the loaded tag: `export DATACTL_POSTGRES_IMAGE=postgres:16`. For Kubernetes, load the image archive into your registry and set `image.repository`.

Then continue with [First sign-in](install.md#first-sign-in).

## What the bundle does not contain

Container images other than datactl and, when you add it, `postgres:16` (see `DIST_OFFLINE_EXTRA` in the `Makefile`). A root CA bundle (datactl in the container does not carry one). Packages signed by a repository key: there is no repository.
