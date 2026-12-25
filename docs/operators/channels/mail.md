# Mail

The gateway is an SMTP relay behind your mail system. It decides for each recipient, by domain and group, on the headers, the body and every attachment; passes the untouched message on to the next hop; refuses it with `550 5.7.1` and the reason; or holds it.

## Behaviour

* **Per recipient.** Recipients map to destinations: a mapping in the route (`recipients`: address or `@domain` to a destination ID), then a registered destination whose hosts list the domain, otherwise an unregistered external recipient. The sender becomes the subject (kind `human`, an opaque `mailbox:` identifier, groups from `groups`).
* **All refused:** `550 5.7.1` naming the code, the message, the decision and the permitted alternative, with no content. Your mail system tells its user.
* **Some refused:** the message is accepted for the others. A sender in one of your own domains (`own_domains`) gets a notice (null return path, `Auto-Submitted: auto-generated`) that lists the refused recipients and the reason, never the content or the subject.
* **Notices only to your own domains.** An envelope sender is only a claim; a notice to an outside address would be backscatter and would name your recipients to a stranger. With `own_domains` empty nobody gets notices.
* **Held:** accepted, kept encrypted on the gateway, and not delivered until a reviewer releases it (`POST /api/v1/mail-holds/{id}/release`, permission `mail.release`, with a second factor), or until `hold_hours` (72 when empty) end, when it is not delivered and the sender is told. When the rule's code is `approval_required`, somebody other than the sender must release. The control plane shows metadata only: sender, recipients, classes, reason, and keeps it for 90 days after the decision (`mail_holds.retention` in the server configuration). Each running copy of a gateway has its own holds; a decision goes to the copy that has the message. A restore from backup returns unconfirmed decisions to `held`. While the control plane is away held mail stays held; it is never released for lack of an answer.
* **Cannot be read** (encrypted with PGP or S/MIME, unknown binary attachments, unreadable MIME, encrypted archives): marked `uninspectable`; the policy decides. A text part in an unknown character set or transfer encoding, or text beyond 16 MiB, marks the message `partial`. A value cut in two by the structure of the message is found, because the text of all parts is inspected joined as well.
* **No loss, no duplicate.** A message is on disk (sealed) before the `250`. The identity of a message is a hash of sender, recipients and bytes: the same message again is accepted once. After a kill the queue goes on where it was. If the gateway did not see the next hop's answer to the end of DATA, it does not send again by itself: the recipient becomes `unknown`, appears as a hold with code `delivery_unknown`, and a reviewer is asked (again, if it had been released before; release sends it again, which can duplicate it at the next hop; the Message-ID is unchanged for the receiver to drop duplicates). If nobody decides in time it is not sent again, the record stays `unknown` and the sender is told that delivery is uncertain.
* **No loops.** No notice goes to a null sender, to automatic mail (`Auto-Submitted` other than `no`), bulk, list or `Precedence` mail, or to anything that carries `X-Datactl-Notice`. Notices have a null return path.
* **Door.** No open relay: only clients in `networks`, or with a verified client certificate whose name is in `client_names`. Size (`max_message_bytes`, default 25 MiB), recipients per message (`max_recipients`, default 100) messages per minute per client (`rate_per_minute`) and the bytes all connections hold together (256 MiB, then `452 4.3.1`) are limited. Messages with bare line feeds or carriage returns are refused (550 5.6.0), never repaired, so that no other system can read them as the end of the message.
* `8BITMIME`, `SMTPUTF8`, `SIZE`, `PIPELINING`, `STARTTLS` are offered. The next hop must offer STARTTLS and its certificate is verified, unless the operator allows a plain next hop for a loopback test setup.
* Decision records name no address and no content; a delivery is a record of its own (`queued`, `held`, `released`, `forwarded`, `failed`, `unknown`, `withheld`).

## Gateway

Route kind `mail` (protocol `smtp`), upstream `smtp://next-hop:25` (`smtps://` for implicit TLS), destination the next hop. Settings under `channel`: `networks`, `client_names`, `own_domains`, `groups`, `recipients`, `max_recipients`, `max_message_bytes`, `rate_per_minute`, `hold_hours`.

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

## Microsoft 365 and Google Workspace (not tested)

These steps follow the products' documentation and have not been run against them.

* **Microsoft 365:** in Exchange admin, add a connector from Office 365 to a partner organisation (or a mail flow rule with "route using a connector") that sends outbound mail to `gateway.corp.example:25` with TLS and certificate validation; add the gateway's address range as a trusted source on the gateway side, or a client certificate of the connector in `client_names`. Make the gateway's next hop the Microsoft 365 smart host (`<tenant>.mail.protection.outlook.com`), whose connector accepts mail from the gateway's certificate or IP.
* **Google Workspace:** in Admin console, Apps, Google Workspace, Gmail, Routing, add a routing rule for outbound mail with "Change route" to a host that points to the gateway, with TLS required; accept returning mail from the gateway on the inbound gateway setting of the same account.

## What it does not see

Mail that does not pass the relay (webmail, other paths, other connectors), messages encrypted end to end that the policy lets through, and delivery after the next hop accepted the message.
