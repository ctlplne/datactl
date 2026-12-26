# Dependencies

Runtime dependencies of the product binaries. Each entry states why the standard library is not enough. Development-only tools are listed separately. Versions are pinned in `go.mod` and `web/package-lock.json`.

## Go

| Module | Licence | Used for |
|---|---|---|
| `github.com/jackc/pgx/v5` | MIT | PostgreSQL driver and pool, also used by the PostgreSQL connector. The standard library has no driver. |
| `github.com/twmb/franz-go` | BSD-3-Clause | The Kafka source. The Kafka protocol has some seventy requests with versions of their own, record batches, four compressions and SASL; writing that is a project of its own. Pure Go, maintained. No consumer group is used and client telemetry is turned off. |
| `github.com/twmb/franz-go/pkg/kmsg` | BSD-3-Clause | The request and answer types of the Kafka protocol, a module of its own beside franz-go. |
| `github.com/twmb/franz-go/pkg/kfake` | BSD-3-Clause | Tests only: the in-memory broker that stands in for Kafka, with SASL and ACLs. It is in no product binary. |
| `go.yaml.in/yaml/v3` | MIT and Apache-2.0 | Policy documents, configuration, ledgers and YAML files in scanned sources. The standard library has no YAML parser. |
| `github.com/danielgtaylor/huma/v2` | MIT | Typed API operations, request validation and the generated OpenAPI document. Keeps the published contract equal to the code. |
| `golang.org/x/crypto` | BSD-3-Clause | Argon2id and scrypt through `internal/crypto`. Not in the standard library. |
| `golang.org/x/crypto/x509roots/fallback` | BSD-3-Clause | The public root certificates, compiled in through `internal/netx`. The standard library uses them only when the system has no roots of its own, as in the container image, which holds nothing but the programs. Without them every https source, webhook and model call fails there. Keep it current: it is the list of authorities that the image trusts. |
| `golang.org/x/net` | BSD-3-Clause | HTML tokenizer for scanned documents, and idle time handling for HTTP. |
| `golang.org/x/text` | BSD-3-Clause | Decoding of legacy character sets and Unicode normalisation in scanned documents. |
| `golang.org/x/sys` | BSD-3-Clause | Sandbox of the document parser (Landlock, seccomp, resource limits) and the file system connector (`openat`, `statx`, extended attributes, macOS ACLs). |
| `github.com/aws/aws-sdk-go-v2/...` | Apache-2.0 | The S3 connector: request signing, retries, the S3 protocol, role assumption and policy simulation. The Redshift connector: the Data API client (`service/redshiftdata`), signing and role assumption. Writing the signing and protocol code ourselves would be larger and riskier. |
| `github.com/aws/aws-sdk-go-v2/service/{organizations,ec2,rds,redshift,dynamodb,opensearch,elasticache,memorydb,efs,fsx,sqs,sns,kinesis,kafka,secretsmanager,bedrockagent,sagemaker,redshiftserverless,opensearchserverless,backup,dynamodbstreams}` | Apache-2.0 | Cloud account discovery for AWS, and the DynamoDB source (items and streams). These services speak five wire protocols (Query, EC2 Query, JSON, REST JSON and Smithy RPC v2 with CBOR). The modules are generated from the AWS service models, so that request and answer names are the vendor's own. The default credential chain is not used. |
| `github.com/go-ldap/ldap/v3` | MIT | The directory connector: encoding of searches and paging. The connector opens every connection itself through `internal/netx` and hands it over. The standard library has no LDAP client. |
| `github.com/go-asn1-ber/asn1-ber` | MIT | The encoding below LDAP, used directly for server controls that go-ldap does not know. |
| `github.com/go-sql-driver/mysql` | MPL-2.0 | The MySQL and MariaDB connector. The standard library has no driver. Used unmodified. |
| `go.mongodb.org/mongo-driver/v2` | Apache-2.0 | The MongoDB connector: wire protocol, BSON, topology discovery, server selection and authentication. Every connection is opened through `internal/netx` by a dialer handed to the driver. The standard library has no MongoDB client, and writing SCRAM, OP_MSG and the discovery rules ourselves would be larger and riskier. |
| `github.com/klauspost/compress` | BSD-3-Clause, Apache-2.0 and MIT | Zstandard and Snappy in scanned files. |
| `github.com/ulikunitz/xz` | BSD-3-Clause | XZ in scanned files and the bundled PostgreSQL archive. |
| `github.com/bodgit/sevenzip` | BSD-3-Clause | 7z archives in scanned files. Runs only inside the parser sandbox. |
| `github.com/parquet-go/parquet-go` | Apache-2.0 | Parquet files in scanned object stores. Runs only inside the parser sandbox. |

Pulled in by the modules above:

| Module | Licence | Needed by |
|---|---|---|
| `filippo.io/edwards25519` | BSD-3-Clause | go-sql-driver/mysql (MariaDB's ed25519 sign-in) |
| `github.com/Azure/go-ntlmssp` | MIT | go-ldap (NTLM sign-in, which the connector does not use) |
| `github.com/andybalholm/brotli` | MIT | parquet-go, sevenzip |
| `github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery` | Apache-2.0 | The DynamoDB module |
| `github.com/aws/smithy-go` | Apache-2.0 | aws-sdk-go-v2 |
| `github.com/bodgit/plumbing` | BSD-3-Clause | sevenzip |
| `github.com/bodgit/windows` | BSD-3-Clause | sevenzip |
| `github.com/google/uuid` | BSD-3-Clause | parquet-go |
| `github.com/hashicorp/golang-lru/v2` | MPL-2.0 | sevenzip |
| `github.com/jackc/pgpassfile` | MIT | pgx |
| `github.com/jackc/pgservicefile` | MIT | pgx |
| `github.com/jackc/puddle/v2` | MIT | pgx |
| `github.com/parquet-go/bitpack` | Apache-2.0 | parquet-go |
| `github.com/parquet-go/jsonlite` | MIT | parquet-go |
| `github.com/pierrec/lz4/v4` | BSD-3-Clause | parquet-go, sevenzip |
| `github.com/spf13/afero` | Apache-2.0 | sevenzip |
| `github.com/stangelandcl/ppmd` | MIT | sevenzip |
| `github.com/xdg-go/scram` | Apache-2.0 | mongo-driver (SCRAM sign-in) |
| `github.com/xdg-go/stringprep` | Apache-2.0 | mongo-driver (SASLprep of passwords) |
| `github.com/youmark/pkcs8` | MIT | mongo-driver (encrypted client keys) |
| `github.com/twpayne/go-geom` | BSD-2-Clause | parquet-go |
| `go4.org` | Apache-2.0 | sevenzip |
| `golang.org/x/sync` | BSD-3-Clause | pgx |
| `google.golang.org/protobuf` | BSD-3-Clause | parquet-go |

The Azure Blob Storage and Google Cloud Storage connectors add no module. They speak the public REST and JSON protocols over `net/http` through `internal/netx` and the shared `internal/connector/cloudhttp`, and sign through `internal/crypto` (HMAC-SHA256 for shared keys, RSA signatures for service account keys and application certificates). The Azure SDK modules (`azcore`, `azidentity`, `azblob`) and the Google client were considered and left out: they read the environment and default credential chains by design, bring their own retry and HTTP stacks around `netx`, and add telemetry hooks and gRPC that the egress policy would have to be taught about.

The Microsoft 365 connector adds no module either. It speaks Microsoft Graph over `net/http` through `internal/netx` and `internal/connector/cloudhttp` and signs client assertions through `internal/crypto`. The Microsoft Graph and MSAL SDKs were left out for the same reasons as the Azure SDK. The Slack connector adds none either: it speaks the Web API over `net/http`, and the Slack SDKs were left out so that every request goes through `netx` with its own pacing. The Confluence and Jira connector likewise uses `net/http` and no Atlassian SDK, and the GitHub and GitLab connectors no vendor SDK and no git library: they read through the REST APIs only and share the reading of added lines in `internal/connector/codehost`. The Okta connector uses `net/http` and no Okta SDK.

Avro files are read by our own bounded reader in `internal/parse/avro.go`. The common library is no longer maintained and has open denial-of-service advisories (GO-2026-5046, GO-2026-5047, GO-2026-5048).

`internal/archtest` fails when the product links a module that is missing here or has another licence.

## Considered and not used

| Module | Why |
|---|---|
| `github.com/crewjam/saml` (BSD-2-Clause), `github.com/russellhaering/goxmldsig` (Apache-2.0) | A SAML service provider needs a signature check that cannot be wrapped. Both have a public record of signature bypasses (CVE-2020-27846, CVE-2020-15216, GHSA-rrfw-hg9m-j47h, GHSA-j2jp-wvqg-wc2g) found through advisories only; their code was not read. `internal/saml` implements the one shape SAML needs on `encoding/xml`: no DTD, comment or processing instruction, unique identifiers, exactly one assertion, one signature directly inside the element it covers, exclusive canonicalisation, pinned keys. Signature verification itself is in `internal/crypto`. |

## Console

Direct runtime dependencies of the console in `web/`. Exact versions are in `web/package.json` and `web/package-lock.json`. Fonts are served from the binary; the console loads nothing from another host.

| Package | Licence | Used for |
|---|---|---|
| `react`, `react-dom` | MIT | The user interface. |
| `react-router-dom` | MIT | Routes, deep links and filters kept in the address. |
| `@tanstack/react-query` | MIT | Loading, paging and refreshing API data with one cache. |
| `react-hook-form`, `@hookform/resolvers`, `zod` | MIT | Forms with real validation (setup, invitation) and one schema per form. |
| `lucide-react` | ISC | Icons. Only the icons used are bundled. |
| `clsx`, `tailwind-merge` | MIT | Composing class names without conflicts. |
| `yaml` | ISC | Reading and writing policy documents in the rule builder, so that the builder and the text show the same document. The server stays the authority and checks every document. |
| `qrcode-generator` | MIT | Drawing the authenticator QR code in the browser as SVG, so the secret never leaves the page. |
| `@fontsource-variable/sora`, `@fontsource-variable/syne`, `@fontsource/dm-mono` | OFL-1.1 (font files), MIT (packaging) | The interface typeface, the wordmark typeface and the machine data typeface, served from the binary. |

## Release packaging tools

Used only by `packaging/` to write the release (`make dist`). They are build tools: no product binary links them, and `internal/archtest` fails when one of them enters `datactl`, `datactl-verify`, `datactl-verify-release` or the container helper, or when the packager links a module that is not listed here.

| Module | Licence | Used for |
|---|---|---|
| `github.com/google/rpmpack` | Apache-2.0 | Writes `.rpm` packages in pure Go, so that a release can be built on any computer without `rpmbuild`. Debian packages, archives, images, the SBOM and the manifest are written with the standard library. |
| `github.com/cavaliergopher/cpio` | BSD-3-Clause | The payload format inside an rpm, needed by rpmpack. |
| `github.com/klauspost/pgzip` | MIT | Gzip of the rpm payload, needed by rpmpack. |

## Development and test only

| Tool or module | Licence | Used for |
|---|---|---|
| `vite`, `@vitejs/plugin-react`, `tailwindcss`, `@tailwindcss/postcss`, `postcss`, `terser`, `typescript` | MIT, Apache-2.0 | Building the console into `internal/webui/dist`. |
| `openapi-typescript` | MIT | Generating `web/src/lib/api.gen.ts` from `api/openapi.json`; the build fails when the file is stale. |
| `vitest`, `jsdom`, `@testing-library/*` | MIT | Unit and component tests of the console. |
| `@playwright/test`, `@axe-core/playwright` | Apache-2.0, MPL-2.0 | Browser tests against the real binary, and accessibility checks of every screen. |
| `eslint`, `typescript-eslint`, `eslint-plugin-react`, `eslint-plugin-react-hooks`, `eslint-plugin-jsx-a11y`, `globals` | MIT, ISC | Static checks of the console. |
| Azurite (`mcr.microsoft.com/azure-storage/azurite`, MIT) and fake-gcs-server (`fsouza/fake-gcs-server`, BSD-2-Clause) | MIT, BSD-2-Clause | Emulators of the Azure Blob service and the Google Cloud Storage JSON API for the connector tests, run as separate containers pinned by digest. Never linked, never shipped. They prove wire formats; the connector pages say what they cannot prove. |
| MinIO server and `mc` | AGPL-3.0 | A real S3-compatible store for connector tests and the evaluation lab, run as separate programs. Never linked, never shipped. |
| `github.com/modelcontextprotocol/go-sdk` | MIT and Apache-2.0 | `internal/mcp/conformance` only: the official Model Context Protocol SDK, used as an independent client and server to prove `internal/mcp`. No product package imports it. Its transitive modules (`google/jsonschema-go`, `golang.org/x/oauth2`, `segmentio/encoding`, `yosida95/uritemplate`) are permissive and test-only. |

## Channels (decision API, ICAP, mail)

No new third-party module. The ICAP server, the SMTP server and the SMTP client are written on the standard library; `golang.org/x/text` was already a dependency of the parsers and is used to decode mail charsets. `sdk/go` is a separate module without dependencies; the root module refers to it with a `replace` directive so that the lab's example application can use it. `sdk/typescript` has no runtime dependencies. Squid and Postfix (container images built from Debian packages) are run by the `channels` tests only, as separate programs, never linked or shipped.
