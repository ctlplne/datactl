# Mail

The gateway is an SMTP relay behind your mail system. It decides for each recipient, by domain and group, on the headers, the body and every attachment; passes the untouched message on to the next hop; refuses it with `550 5.7.1` and the reason; or holds it.

## Behaviour

* **Per recipient.** Recipients map to destinations: a mapping in the route (`recipients`: address or `@domain` to a destination ID), then a registered destination whose hosts list the domain, otherwise an unregistered external recipient. The sender becomes the subject (kind `human`, an opaque `mailbox:` identifier, groups from `groups`).
* **All refused:** `550 5.7.1` naming the code, the message, the decision and the permitted alternative, with no content. Your mail system tells its user.
* **Some refused:** the message is accepted for the others. A sender in one of your own domains (`own_domains`) gets a notice (null return path, `Auto-Submitted: auto-generated`) that lists the refused recipients and the reason, never the content or the subject.
* **Notices only to your own domains.** An envelope sender is only a claim; a notice to an outside address would be backscatter and would name your recipients to a stranger. With `own_domains` empty nobody gets notices.
* **Held:** accepted, kept encrypted on the gateway, and not delivered until a reviewer releases it (`POST /api/v1/mail-holds/{id}/release`, permission `mail.release`, with a second factor), or until `hold_hours` (72 when empty) end, when it is not delivered and the sender is told. When the rule's code is `approval_required`, somebody other than the sender must release (see *Who is asked* below). The control plane shows metadata only: sender, recipients, classes, reason, and keeps it for 90 days after the decision (`mail_holds.retention` in the server configuration). Each running copy of a gateway has its own holds; a decision goes to the copy that has the message. A restore from backup returns unconfirmed decisions to `held`. While the control plane is away held mail stays held; it is never released for lack of an answer.
* **Cannot be read** (encrypted with PGP or S/MIME, unknown binary attachments, unreadable MIME, encrypted archives): marked `uninspectable`; the policy decides. A text part in an unknown character set or transfer encoding, or text beyond 16 MiB, marks the message `partial`. A value cut in two by the structure of the message is found, because the text of all parts is inspected joined as well.
* **No loss, no duplicate.** A message is on disk (sealed) before the `250`. The identity of a message is a hash of sender, recipients and bytes: the same message again is accepted once. After a kill the queue goes on where it was. If the gateway did not see the next hop's answer to the end of DATA, it does not send again by itself: the recipient becomes `unknown`, appears as a hold with code `delivery_unknown`, and a reviewer is asked (again, if it had been released before; release sends it again, which can duplicate it at the next hop; the Message-ID is unchanged for the receiver to drop duplicates). If nobody decides in time it is not sent again, the record stays `unknown` and the sender is told that delivery is uncertain.
* **No loops.** No notice goes to a null sender, to automatic mail (`Auto-Submitted` other than `no`), bulk, list or `Precedence` mail, or to anything that carries `X-Datactl-Notice`. Notices have a null return path.
* **Door.** No open relay: only clients in `networks`, or with a verified client certificate whose name is in `client_names`. Proof of who hands mail over is described under *Who may hand mail over*. Size (`max_message_bytes`, default 25 MiB), recipients per message (`max_recipients`, default 100) messages per minute per client (`rate_per_minute`) and the bytes all connections hold together (256 MiB, then `452 4.3.1`) are limited. Messages with bare line feeds or carriage returns are refused (550 5.6.0), never repaired, so that no other system can read them as the end of the message.
* `8BITMIME`, `SMTPUTF8`, `SIZE`, `PIPELINING`, `STARTTLS` are offered. The next hop must offer STARTTLS and its certificate is verified, unless the operator allows a plain next hop for a loopback test setup.
* Decision records name no address and no content; a delivery is a record of its own (`queued`, `held`, `released`, `forwarded`, `failed`, `unknown`, `withheld`).

## Who is asked about held mail

When a message is held, everybody who may release it (`mail.release`: security analysts and independent approvers) is told in the console inbox and on their confirmed personal channels, once for each hold and round, with a link to `/mail/{id}`. The notification names no sender, recipient or subject. When the rule asks for somebody other than the sender, the sender is not asked. The outcome is written to the audit trail and sent to nobody. If nobody but the sender holds the permission, the people who manage roles are told, once for each message, so that they can give it to a second person before the hold ends. When a sender tried again and two copies of the gateway hold the same message, one decision settles both: one copy carries it out and the other drops its own without a word.

## A new gateway token

Rotating the token (`POST /api/v1/services/{id}/rotate`) makes everything that the gateway sealed with the old one unreadable: queued and held mail, inspection uploads and the saved policy. **The mail queue has to be empty first.**

1. Stop your mail system from sending to this gateway (in Postfix, remove the content filter; in a cloud service, turn the rule off).
2. Have held mail decided, or wait for the holds to end.
3. Wait until the queue is empty. `GET /api/v1/gateway-groups` shows each copy's report: `mail_queue` is `0` when nothing is to be delivered, held or still to be told to the control plane (the report is up to 15 seconds old). The same on the gateway's host: `ls <state>/mail` lists nothing.
4. Stop the gateway. `spool_depth` in the report should be `0` as well, so that no decision record is waiting.
5. Rotate the token. In the state directory remove `bundle.sealed`, `mail/`, `inspect/` and `api/`; keep `records.jsonl` and `copy-id`.
6. Start the gateway with the new token. It fetches the policy again; a gateway started with `--trust` keeps trusting those keys.

If the token was stolen, rotate at once and accept the loss: tell the senders of the held mail, which the control plane lists.

## Losing no accepted mail

The `250` means that the gateway has taken responsibility for a message. From then on the only copy is on the gateway's disk, until the next hop accepts it. Plan for that disk as you would for a mail server's queue.

* **Keep the state directory (`--state`) on durable storage** that outlives the host: a replicated or snapshotted block volume, or redundant disks. It must honour `fsync` on files and directories; network file systems that do not are not safe for it. In a container it is a volume, never the container's own layer.
* **What is in it:** `mail/` (one sealed message and one sealed state file for each message), `records.jsonl` (decision records not yet uploaded), `copy-id` (which copy this is), `bundle.sealed` (the last policy), `api/` and `inspect/`. Everything belongs together. Size it for the queue limit (1 GiB by default) plus the record store (256 MiB) and inspection uploads.
* **One gateway process per directory.** Replicas each have their own, and each holds its own mail.
* **The files are sealed with a key from the gateway's token.** Keep the token where you keep other credentials: without it the directory cannot be read.
* **To move it to another host:** stop the gateway, move or attach the whole directory, and start a gateway there with the same token and `--state`. Queued mail goes on, held mail waits as before, the copy keeps its identity and takes the decisions made meanwhile. Holds whose time ran out while it was away end undelivered and their senders are told.
* **With another gateway identity or token the relay refuses to start** and says how many messages it cannot open; nothing is deleted. (A whole state directory under another token is refused by the gateway itself.) Do not copy `mail/` into another gateway's directory.
* **When a host dies and its disk with it,** the accepted mail on it is lost. The control plane then shows that copy's held mail with `copy_gone` true after an hour without a report, and the audit event for the silent copy says how much mail it held. Tell the senders; the decision records name the messages.

## Gateway

Route kind `mail` (protocol `smtp`), upstream `smtp://next-hop:25` (`smtps://` for implicit TLS), destination the next hop. Settings under `channel`: `networks`, `client_names`, `sender_header`, `sender_secrets`, `only_own_senders`, `own_domains`, `groups`, `recipients`, `max_recipients`, `max_message_bytes`, `rate_per_minute`, `hold_hours`.

```
datactl gateway --server https://datactl.internal --token-file … \
  --mail-listen 10.0.0.5:2525 --mail-hostname gateway.corp.example \
  --mail-cert gw.pem --mail-key gw.key --mail-client-ca mailsystem-ca.pem --mail-next-hop-ca nexthop-ca.pem
```

Certificates and keys are read only from below a `--secrets` directory. `--mail-next-hop-ca` adds an authority to the system's and the built-in public ones; `--mail-client-ca` is the only authority accepted for client certificates. Without `--mail-cert` the relay offers no STARTTLS; use that on a loopback address only. Plan disk for the queue (1 GiB by default; a full queue answers `452 4.3.1`, which makes the sender retry).

## Postfix (tested)

Tested with Postfix 3.7 in a container (`lab/channels/testdata/postfix.sh`): the gateway is a content filter, and returns mail to a second smtpd of Postfix that does not filter.

```
# main.cf
content_filter = smtp:[gateway.internal]:2525
smtp_tls_security_level = verify          # check the certificate of the gateway
smtp_tls_CAfile = /etc/postfix/gateway-ca.pem

# master.cf: where the gateway hands mail back
127.0.0.1:10026 inet n - n - - smtpd
  -o content_filter=
  -o smtpd_recipient_restrictions=permit_mynetworks,reject
  -o mynetworks=127.0.0.0/8
  -o smtpd_tls_security_level=none
```

The gateway route's next hop is `smtp://127.0.0.1:10026`, a registered destination. The Postfix test used plain connections between the two. TLS on both sides, the refusal of a next hop that cannot be verified and client certificates are tested against the gateway's own test peers, not against Postfix.

## Who may hand mail over

A route admits a client by its network (`networks`) or its certificate (`client_names`). That is enough for a mail server that only you use. A cloud mail service sends every customer's mail from the same addresses, so a route that such a service reaches needs proof that the message comes from **your** organisation:

* **`sender_header` and `sender_secrets`.** Your mail system adds a header with a secret value before it sends a message to the gateway. The gateway compares it in constant time, refuses a message without it (`550 5.7.1 This relay does not accept mail from this sender`, the same answer for every reason), and removes the header before the message is inspected, recorded, held or delivered. The header name starts with `X-`. Only the message's own header counts; the same header inside an attached message stays where it is and proves nothing.
* **The secret** is a reference like every other credential of a gateway: `file:/…` below a `--secrets` directory, or `env:DATACTL_SECRET_…`. Use at least 32 random characters without spaces (`openssl rand -hex 24`). It is read for every message.
* **Changing it without a gap:** add the new reference as the second entry of `sender_secrets`, change the value in your mail system, then remove the old reference. Both values are accepted while both are listed.
* **`only_own_senders`** refuses envelope senders outside `own_domains`. It is on when not set and a network of the route is not private. A bounce, which has no sender, is then accepted for recipients in `own_domains` only. That also refuses automatic replies to outside addresses: keep them off this route (see below).
* **A route that is open is not saved.** A network that is not private needs `sender_header` or `client_names`, and `own_domains` when only own senders are accepted. A gateway that holds such a route from before keeps it closed (`421`), is not ready (`/readyz`), and says why in its report. It does the same when the secret cannot be read.

## Microsoft 365 and Google Workspace

**Nobody has tried these steps with a real tenant.** They were written from the vendors' pages as they stood on 2026-12-26, named below with their dates. Menu names change; trust the vendor's page over this one, and try it with one test mailbox and one test recipient first.

For both: give the gateway a fixed public address and a DNS name with a certificate from a public authority (`--mail-cert`, `--mail-key`), add the address to your SPF record, make the secret, and set up the gateway route **first**:

```
"channel": {
  "networks": ["<the vendor's published outbound ranges>"],
  "sender_header": "X-Datactl-Relay",
  "sender_secrets": ["file:/etc/datactl/secrets/relay-sender"],
  "own_domains": ["<your mail domains>"]
}
```

The secret is visible to the administrators of your mail service, who configure the rule. It is not visible to recipients: the gateway removes it.

### Microsoft 365 (Exchange Online)

Sources: [Integrate Microsoft 365 with an email add-on service](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-connectors-to-configure-mail-flow/integrate-office-365-with-an-email-add-on-service) (updated 2026-12-09), [Mail flow rule actions](https://learn.microsoft.com/en-us/exchange/security-and-compliance/mail-flow-rules/mail-flow-rule-actions) (updated 2026-12-09), [Mail flow rule conditions and exceptions](https://learn.microsoft.com/en-us/exchange/security-and-compliance/mail-flow-rules/conditions-and-exceptions) (updated 2026-09-01) and [New-TransportRule](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-transportrule) (updated 2026-11-16).

1. **Gateway route:** next hop `smtp://<your-domain>.mail.protection.outlook.com:25`, registered as the destination of the next hop, and the settings above.
2. **Connector to the gateway.** Exchange admin center, Mail flow, Connectors, Add a connector. Connection from *Office 365*, to *Your organization's email server*. Use *Only when I have a transport rule set up that redirects messages to this connector*. Smart host: the gateway's DNS name. Keep *Always use TLS*, *Issued by a trusted certificate authority*, and match the subject name to the gateway's name. Validate with a test address.
3. **Connector back.** A connector from *Your organization's email server* to *Office 365* that authenticates the gateway by its IP address (PowerShell: `New-InboundConnector … -ConnectorType OnPremises -SenderIPAddresses <gateway address> -SenderDomains * -RequireTls $true`). The gateway presents no client certificate.
4. **Transport rule.** One rule that does both: *Set the message header* `X-Datactl-Relay` *to* the secret, and *Redirect the message to the following connector*. Apply it if the sender is *Inside the organization*; **except if the sender's IP address is the gateway's** (that stops the loop, because the gateway removes the header and passes the message on); stop processing more rules.
   ```
   New-TransportRule -Name "datactl" -FromScope InOrganization `
     -SetHeaderName "X-Datactl-Relay" -SetHeaderValue "<secret>" `
     -RouteMessageOutboundConnector "<connector of step 2>" `
     -ExceptIfSenderIpRanges <gateway address> -StopRuleProcessing $true
   ```
5. **Automatic replies** have no envelope sender and are refused for outside recipients while `only_own_senders` is on. Except them in the rule (`-ExceptIfMessageTypeMatches OOF`); **they then leave without inspection**. Check other automatic message types in your tenant.
6. Watch the first day for loops and refusals in the message trace.

### Google Workspace

Sources: [Add Gmail routing settings](https://knowledge.workspace.google.com/admin/gmail/advanced/add-gmail-routing-settings) (updated 2026-12-17), [Add an outbound gateway for outgoing email](https://knowledge.workspace.google.com/admin/gmail/advanced/add-an-outbound-gateway-for-outgoing-email) (updated 2026-12-17) and [Route outgoing SMTP relay messages through Google](https://knowledge.workspace.google.com/admin/gmail/advanced/route-outgoing-smtp-relay-messages-through-google) (updated 2026-12-17).

1. **Gateway route:** next hop `smtp://smtp-relay.gmail.com:587`, and the settings above. The gateway speaks STARTTLS and signs in with no password, so the relay service has to accept it by IP address.
2. **SMTP relay service (the way back).** Admin console, Menu, Apps, Google Workspace, Gmail, Routing, SMTP relay service, Configure. Allowed senders: *Only addresses in my domains*. Authentication: *Only accept mail from the specified IP addresses*, with the gateway's address. Turn on *Require TLS encryption*. Set at the top-level organisation.
3. **Route to the gateway.** Menu, Apps, Google Workspace, Gmail, Hosts, Add Route: the gateway's name, port 25, with *Require secure transport (TLS)*, *Require CA signed certificate* and *Validate certificate hostname*. Test the TLS connection.
4. **Routing rule.** Gmail, Routing, Configure: *Outbound messages*; *Modify message*; *Add custom headers* with `X-Datactl-Relay` and the secret; *Change route* to the route of step 3. Changes can take up to 24 hours.
5. **Check for a loop before you widen it:** Google's pages do not say whether routing rules apply to mail that comes in through the SMTP relay service. Send one test message and read its headers and the Admin log events. If it comes to the gateway twice, limit the rule so that it does not match mail from the relay.
6. **Check the header is added, not doubled:** send a message that already has an `X-Datactl-Relay` header and confirm in the gateway's report that it is accepted: the gateway takes every copy of the header out.
7. Google limits the relay to 100 recipients in one message (the gateway's default `max_recipients`) and by volume; a `421` from it is retried by the gateway.

## What it does not see

Mail that does not pass the relay (webmail, other paths, other connectors), messages encrypted end to end that the policy lets through, and delivery after the next hop accepted the message.
