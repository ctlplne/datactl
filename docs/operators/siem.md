# Export to a SIEM

datactl can send its events to another system: a SIEM or a log collector.

## Events

| Class | What | Fields |
|---|---|---|
| audit | Every audited action | number in the audit chain, action, outcome, actor and target identifiers |
| decision | Decisions of gateways | gateway, channel, action, outcome, rule, reason code, classes, level |
| case | Steps of cases | case, number, event, kind, severity, state, assignee identifier |
| change | Steps of reviewed changes | change, event, kind, state, source |
| finding | New and changed findings | finding, source, object, class, level, count, status |

Events hold identifiers, codes and counts. They never hold matched values, content, reasons that people typed or email addresses.

Names are off by default. `include_names` adds paths of objects and names of sources. `include_people` adds the display names of people. Only a tenant administrator can turn them on, and the change is audited.

## Add a destination

`POST /api/v1/export-streams` (permission `export.manage`, after a second factor). At most 10 streams for each organisation. A new stream starts with what happens from now on.

| Format | Address | Token | Notes |
|---|---|---|---|
| `https` | an https URL | bearer token | A POST of `{"schema": "datactl.events/v1", "events": [...]}`. A 2xx answer takes the batch. |
| `splunk_hec` | the collector URL, such as `https://splunk:8088/services/collector/event` | HEC token | Splunk must answer with `"code": 0`. |
| `sentinel` | the logs ingestion endpoint of the data collection endpoint or rule | client secret of an Entra application | Set `entra_tenant_id`, `client_id`, `rule_id` (immutable ID) and `stream_name`. The rows have `TimeGenerated`, `EventId`, `Class` and `Event`. The application needs the role Monitoring Metrics Publisher on the rule. |
| `syslog` | `host:port` | none | RFC 5424 messages over TLS with the octet counting of RFC 5425. Facility 13 (log audit), severity 6. The event is the message, as JSON. |

Add `ca_pem` when an internal authority signed the certificate of the receiver. datactl connects only to the hosts of the stream, follows no redirect and uses no proxy variable. An organisation that does not run the server cannot send to the server itself.

Supply either `token` for a sealed value or `token_ref` for a [secret reference](secrets.md) such as `env:DATACTL_SECRET_SIEM` or `file:/etc/datactl/secrets/siem`. Only the organisation that runs the host can use environment variables. The API returns `has_token` and never returns the value or reference. A reference is resolved when a batch is prepared.

With `ocsf`, each event is an OCSF 1.10.0 object:

| Class | OCSF class |
|---|---|
| finding | Data Security Finding (2006) |
| case | Incident Finding (2005) |
| audit, change, decision | API Activity (6003) |

Fields without a place in OCSF are under `unmapped`. A test checks the required attributes against a list that was copied by hand from the published schema. The output was not validated with the schema itself or an OCSF tool.

## Edit, pause or resume a stream

Use `PUT /api/v1/export-streams/{id}` with the full configuration. Start from the current settings returned by `GET /api/v1/export-streams/{id}`. Send the input fields only. Copy the complete `updated_at` timestamp into `if_updated_at` without rounding. If another administrator saved first, the server replies with HTTP 409 and `stream_changed`. Reload the current settings and review the change again. The console includes this check for edits, pauses and resumes. Older clients that omit `if_updated_at` still make unconditional updates. Delivery progress alone does not change the timestamp.

- To pause or resume, change `paused` and omit both credential fields. Keep `address`, `format`, `settings` and `ca_pem` unchanged, including a custom Sentinel `token_url` and the exact certificate text. The stream keeps its credential and position. A batch already in flight can finish. New events queue while paused, subject to the [retention limits](#lag-loss-and-replay).
- To replace either kind of credential, supply just the new `token` or `token_ref`. This removes the previous value or reference.
- Changing the address, format, any format setting or the trusted certificate text clears the previous credential. Supply the credential for the new configuration in that same update. If you omit it, the reply shows `has_token: false` and an active HTTPS stream can send without an authorization header.

Pause before changing a protected receiver. Confirm the saved destination, `has_token` and the intended event classes before resuming. Check receipt at the destination and watch `waiting` and `last_error`. A saved reference alone does not establish that the server can read it or that the receiver accepts it.

## Delivery

- **At least once.** The position of a stream moves only after the receiver took a batch. After a failure or a restart, the batch is sent again. Each event has an `id` that stays the same: remove repeats by it.
- **In order.** Events are ordered by the database transaction that wrote them. A later event is not sent while an older transaction still runs. A long transaction in the database server delays the export for as long as it runs. You see this as lag.
- **Never in the way.** Writing an event never waits for a receiver.
- **Syslog has no answer.** datactl counts a batch as taken when the receiver closed the connection in order after it read the end. This is weaker than an answer over HTTPS. A receiver that does not close the connection gets the batch again and again.
- **Retries** wait longer each time, up to 5 minutes.

## Lag, loss and replay

`GET /api/v1/export-streams` shows for each stream how many events wait, the age of the oldest, the last success and the last error as a code.

datactl keeps delivered events for 7 days. `POST /api/v1/export-streams/{id}/replay` with `{"from": "..."}` sends them again from that time.

Events that no stream takes are not stored. A broken stream does not grow the database without end: datactl keeps at most 500,000 events for each organisation and none older than 30 days. What a stream loses this way is counted in `dropped` and shown with the time. The audit chain itself keeps everything: [export evidence](evidence.md) for a period that the stream missed.

After a [restore](backup.md), the installation stays on hold for review. Loading historical findings does not create new alerts. When you release the installation, active streams replay the events kept in the backup with their original IDs. Paused streams keep waiting until you resume them.

Treat the whole event ID as an opaque deduplication key. Step 19 gives new events a UUID independent of database position. Older queued events retain their original installation and sequence IDs. Stop older exporters before migrating so that all senders use the same identity for each new event.

Compare the receiver's timeline with the backup time before you resume exports. Events written on the original installation after that time may be missing locally. Keep those receiver records for reconciliation. Stop the old writer before releasing the replacement.

## Not tested

The formats follow the documentation of the vendors. They were tested against stand-ins, not against Splunk, Microsoft Sentinel or a syslog product.
