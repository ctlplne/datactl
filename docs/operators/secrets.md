# Passwords, keys and files that datactl uses

datactl needs credentials to read your sources, to send messages and to reach the destinations behind a gateway. You can give one in two ways. Sources can also use [files, folders and the cloud identity of the server](#files-folders-and-the-identity-of-the-server).

## Type it in

The value is encrypted with a key of your organisation before it is stored. Nobody can read it back, in the console or through the API. It is opened on the server at the moment of use. [Keys](keys.md) says how these keys are replaced.

A stored credential belongs to the place it was given for. When somebody changes the address of a source or a mail server, or anything that decides who can see the credential on the way (the TLS mode, the certificate authority), datactl asks for the credential again (`credential_required`). Otherwise a person who may change a source could send its password to a server of their own.

## Keep it outside datactl

Give a reference in place of the value:

- `file:/etc/datactl/secrets/orders-db`: a file on the host that needs the secret. A line break at the end is ignored.
- `env:DATACTL_SECRET_ORDERS_DB`: an environment variable of the datactl process. Its name has to begin with `DATACTL_SECRET_`.

The value is read at every use, so a secret manager can replace the file at any time.

**Only administrators can name a reference** (permission `settings.manage`). Other people who may add sources type the value.

**A reference leads only to places that the operator of the host set aside.** These are `/etc/datactl/secrets` and `secrets/` in the data directory. Links are followed, and their targets have to be in one of the directories as well. To use other directories, list them in the configuration file; the list replaces the two above:

```yaml
secrets:
  dirs:
    - /run/datactl-secrets
```

or set `DATACTL_SECRETS_DIRS`, separated by commas. A separate gateway takes `--secrets DIR`, which can be repeated; its own default is `/etc/datactl/secrets` and `secrets/` in its state directory.

datactl does not start when its own root key, TLS key or database password lies in one of these directories. Anybody who can configure a source could read them there.

**More than one organisation on a server.** The organisation that holds the platform administrators runs the host and can name every file in these directories. Every other organisation has a directory of its own below them, named like its short name: `file:/etc/datactl/secrets/acme/orders-db` for the organisation `acme`. It cannot name variables.

## Files, folders and the identity of the server

Some settings of a source name something on the server that runs datactl. The same rule holds for all of them: the operator of the server decides what is lent, and the people who configure sources choose from it.

| What | Settings | Who can set it |
|---|---|---|
| A certificate authority, a client certificate | `sslrootcert`, `tls_ca`, `ca_file`, `tls_cert` | Everybody who may configure the source |
| A file that signs datactl in | `tls_key`, `web_identity_token_file`, `federated_token_file` (Azure), `subject_token_file` (Google) | Administrators (`settings.manage`) |
| The folders to scan | `roots` of a source of the kind `files` | Everybody who may configure the source |
| The identity that the server has at its cloud provider | `credential_mode` set to `instance_role`, `container_role` (S3), `managed_identity`, `workload_identity` (Azure) or `metadata_server` (Google) | Administrators of the organisation that runs the server |
| A token service that is not the cloud provider's own | `sts_endpoint`, `iam_credentials_endpoint` (Google federation) | The operator of the server, by listing `host:port` in `secrets.token_services` |

datactl checks this when a source is saved and again whenever it is opened, so narrowing the configuration takes effect at the next scan. A source that asks for more is refused with `host_refused` and the reason. Nobody but an administrator can change the address of a source that signs in with a file or the identity of the server.

**Files** have to be in the directories for secrets above. A platform that projects a token into a directory of its own needs that directory in the list, for example on Amazon EKS:

```yaml
secrets:
  dirs:
    - /etc/datactl/secrets
    - /var/run/secrets/eks.amazonaws.com/serviceaccount
```

**Folders.** Without further configuration the organisation that runs the server can read every folder that the datactl process can read, and other organisations none. Limit both with a list:

```yaml
files:
  roots:
    - /srv/shares
    - /mnt/nas
```

or `DATACTL_FILES_ROOTS`, separated by commas. The organisation `acme` then reads below `/srv/shares/acme` and `/mnt/nas/acme`.

**datactl leaves itself out.** Its data directory with the database, the root key, the TLS key, the configuration file and the directories for secrets are never read by a source, also when a folder around them is scanned, a link or another mount leads to them, or a file has a second name elsewhere. They are listed as excluded. The same holds for views of the running system such as `/proc`, where the environment of processes can be read.

**Network.** Sources and channels of an organisation that does not run the server cannot reach the loopback interface of the server, link-local addresses or the metadata service of a cloud provider, whatever name they use.

### Containers

Mount the files into one of the directories, not the directory that holds the root key:

```yaml
volumes:
  - ./secrets-for-sources:/etc/datactl/secrets:ro
```

In Kubernetes, mount a Secret at `/etc/datactl/secrets`. The links that Kubernetes makes inside the mount work.
