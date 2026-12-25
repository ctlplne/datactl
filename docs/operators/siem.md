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

The token is stored sealed, or is a reference (`env:NAME` or `file:/path`). It is never shown again. When the address changes, give the token again.

With `ocsf`, each event is an OCSF 1.10.0 object:

| Class | OCSF class |
|---|---|
| finding | Data Security Finding (2006) |
| case | Incident Finding (2005) |
| audit, change, decision | API Activity (6003) |

Fields without a place in OCSF are under `unmapped`. A test checks the required attributes against a list that was copied by hand from the published schema. The output was not validated with the schema itself or an OCSF tool.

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

After a [restore](backup.md), datactl sends the kept events again.

## Not tested

The formats follow the documentation of the vendors. They were tested against stand-ins, not against Splunk, Microsoft Sentinel or a syslog product.
