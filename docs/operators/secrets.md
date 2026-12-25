# Passwords and keys that datactl uses

datactl needs credentials to read your sources, to send messages and to reach the destinations behind a gateway. You can give one in two ways.

## Type it in

The value is encrypted with a key of your organisation before it is stored. Nobody can read it back, in the console or through the API. It is opened on the server at the moment of use.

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

### Containers

Mount the files into one of the directories, not the directory that holds the root key:

```yaml
volumes:
  - ./secrets-for-sources:/etc/datactl/secrets:ro
```

In Kubernetes, mount a Secret at `/etc/datactl/secrets`. The links that Kubernetes makes inside the mount work.
