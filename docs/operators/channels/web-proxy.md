# Web traffic through ICAP

A secure web gateway or proxy (Squid, and others that speak ICAP, RFC 3507) hands request bodies to the datactl gateway. The gateway decides with the same policy and classifier as everywhere else and answers `204` (no change) or a block page.

## What is seen, and what is not

* The address of every request (path and query, decoded) and the bodies of uploads and form posts that the proxy sends to the ICAP service (REQMOD): multipart forms with files, raw bodies, JSON, urlencoded forms, `gzip` and `deflate` bodies, archives inside archives. Response bodies if the proxy also sends them (RESPMOD), decided as `file.download`.
* **Every request is decided and recorded**, also one without a body (as `form.submit`), because data leaves in paths and queries. Expect one record for each request the proxy sends. A policy that denies an unregistered destination whatever the content therefore blocks browsing to unregistered hosts through this service. The template "A first policy for a gateway" does not: pages and forms may go anywhere unless they carry a secret, restricted data or something that cannot be read; files go only to approved places; downloads come in.
* **HTTPS bodies and paths are visible only when the proxy decrypts them** (SSL bump). Without it the gateway sees only the host of a `CONNECT`. Traffic that does not pass the proxy is not seen at all.
* **Brotli (`br`) and Zstandard (`zstd`) bodies are not inspected**: they are marked `uninspectable`, and the policy decides. For downloads, keep servers from sending them by making the proxy offer only what can be read: in Squid, `request_header_access Accept-Encoding deny all` followed by `request_header_replace Accept-Encoding gzip, deflate`, as the tested file does.
* A body over the route's limit (`max_request_bytes`, 32 MiB when empty), with an encoding that cannot be undone, that cannot be read, or that was not inspected within 15 seconds is marked `uninspectable` or `partial`; the policy decides (normally hold or deny). A hold has no approval flow on the web: the user gets the block page.
* The bytes that all connections hold together are bounded (256 MiB). Beyond that the gateway answers `503`, and the proxy does what `bypass` says.
* The gateway never rewrites web bodies. A policy that asks for minimisation or redaction gets a refusal.

## Gateway

Create a destination for web hosts that are not registered (trust `unapproved`, locality `external`) and a route of kind `icap` (protocol `icap`) that uses it as its default destination; the route name is the ICAP service name. Hosts of other registered destinations (a partner, a sanctioned cloud service) are matched by name and port. Route settings under `channel`:

| Setting | Meaning |
|---|---|
| `trusted_proxies` | The proxies that may use the service. Every other client gets `403`; with an empty list every client does. ICAP has no login. |
| `user_header`, `address_header` | Other header names. |
| `groups` | Groups (policy fact `subject.groups`) for a user name or address. |

Start the listener: `datactl gateway … --icap-listen 127.0.0.1:1344`. **ICAP carries the traffic in the clear.** Keep it on a loopback or protected network, or serve it over TLS with `--icap-cert` and `--icap-key` (PEM files below a `--secrets` directory). The `ISTag` of every answer changes when the bundle changes (policy, revocations, destinations), so a proxy drops what it cached.

Over TLS the proxy uses `icaps://`. Squid's options for the authority (`tls-cafile`, `tls-domain`) need a build with OpenSSL (Debian package `squid-openssl`). Debian's default GnuTLS build of Squid 5.7 ends with `assertion failed: Xaction.cc` when it uses `icaps://`, so **ICAP over TLS is tested against a client of our own, not against Squid**.

## Squid

Tested with Squid 5.7 (Debian) against the gateway (`lab/channels`, build tag `channels`). The file is `lab/channels/testdata/squid.conf`:

```
request_header_access Accept-Encoding deny all
request_header_replace Accept-Encoding gzip, deflate

icap_enable on
icap_send_client_ip on
icap_send_client_username on
icap_client_username_header X-Authenticated-User
icap_client_username_encode off
icap_preview_enable on
icap_preview_size 1024
icap_service_failure_limit -1
icap_service datactl_req reqmod_precache icap://gateway.internal:1344/web-upload bypass=off on-overload=block
adaptation_access datactl_req allow all
```

(The test file also adds a `respmod_precache` service for downloads. It omits the username lines because it has no authentication; with an authenticating Squid add them.) `bypass=off` makes Squid refuse the request when the gateway cannot be reached, which is the safe default; `bypass=on` lets traffic through unseen when the gateway is down, which you have to accept explicitly. For downloads add an `icap_service … respmod_precache` and `adaptation_access`, as the tested file does.

The block page names the reason code and the decision, the permitted alternative of the rule, and never repeats what was sent.
