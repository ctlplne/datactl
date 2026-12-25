# Backup format

Version `datactl.backup/v1`. A backup is one file with the extension `.dbk`. From the outside in it is a sealed stream, a zstd stream and a tar archive.

## File name

`datactl-<10 characters>-<UTC time>-<8 characters>.dbk`, for example `datactl-7h2m4k9x1c-20261225T101500Z-3v8q1z0p.dbk`. The first part is the end of the installation's identifier, the last one the end of the backup's identifier. Programs read the header, not the name.

## Sealed stream

| Part | Content |
|---|---|
| Magic | `datactl-sealed/1` and a line break |
| Length | 4 bytes, big endian: the length of the header |
| Header | JSON, readable without a key |
| Body | Chunks of 65,536 bytes of plain text, each sealed with AES-256-GCM (16 bytes longer); the last one may be shorter |

The header is `{"schema":"datactl.backup-header/v1","id":"bkp_…","instance":"ins_…","created_at":…,"version":…,"schema_step":N,"keys":[{"key_id":…,"sealed":…}]}`. Nothing in it can be relied on before the body has been opened.

`keys` has the file key, 32 random bytes, sealed for each recovery key with HPKE (RFC 9180) in base mode: KEM MLKEM768-X25519 (0x647a), KDF HKDF-SHA256, AEAD AES-256-GCM. `info` is `datactl/backup-key/v1/` and the key ID, `aad` is empty, and `sealed` is the encapsulated key followed by the ciphertext, in base64. The key ID is the first 8 bytes, in hexadecimal, of SHA-256 over `datactl recovery key id`, a zero byte and the public key.

The key of the body is HKDF-SHA256 of the file key, with SHA-256 of everything before the body as salt and `datactl/backup-body/v1` as info. The nonce of a chunk is three zero bytes, the number of the chunk from zero in eight bytes, and one byte that is 1 for the last chunk and 0 for the others. So a changed header, a missing, repeated or moved chunk and a cut end all fail to open.

## Recovery keys

| Text | Meaning |
|---|---|
| `dctl_recovery_…` | The secret: 32 bytes in unpadded base64url and a checksum of six characters |
| `datactl-recovery:…` | The public key in base64 |
| `dctl_share_…` | A share of the secret |

A share is one byte version (1), the 8 bytes of the key ID, one byte for the number of shares needed, one byte for the point, and 32 bytes, in base64url with a checksum. The 32 bytes are the values at the point of polynomials over GF(2^8) with the polynomial of AES, one for each byte of the secret, whose value at zero is that byte (Shamir's scheme).

## Archive

Entries come in this order.

| Entry | Content |
|---|---|
| `catalog.json` | The schema steps, and the tables with their columns |
| `tables/<table>/000001` and so on | Rows in the text format of PostgreSQL's `COPY`, UTF-8, with ISO dates in UTC. Each part has about 8 MiB and ends with a row |
| `files/root.key`, `files/<name>` | The root key; the configuration file as `datactl.yaml` |
| `manifest.json` | The manifest in canonical JSON |
| `manifest.sig` | An Ed25519 signature, purpose `backup-manifest`, as described in [evidence-format.md](evidence-format.md) section 3 |

All rows come from one snapshot. Partitioned tables are read through their parent. Generated columns are left out.

The manifest names the backup, the installation, the version, the moment of the snapshot, the schema steps with their checksums, each table with its columns, number of rows, bytes, parts and SHA-256 digest, the files with their digests, how far the audit trail of each tenant had come, the tables that were left out with the reason, and the public key of the signer.

The signer's key is an Ed25519 key whose seed is derived from the root key (HKDF-SHA256, info `datactl/backup-signer`). It is the same for all backups of an installation until the root key changes.

## Reading

A reader accepts a backup only when the stream opens to its marked end, every entry is expected and in order, every table and file has the counts and digest of the manifest, and the signature is right. It then compares the signer with the one it was given. `datactl backup check` also follows the hash chain of every tenant's audit trail to the number in the manifest, and tries the root key on the wrapped keys of every tenant.
