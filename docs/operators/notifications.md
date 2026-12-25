# Notifications

datactl tells people and teams when something needs attention: a case that is about to miss its deadline, a change that waits for approval, a channel that has stopped working. This page explains how to set up the places messages go to, what each state of a message means, and what to do when one does not arrive.

datactl sends nothing until you add a channel, and it connects only to the host and port of the channels you add. Every person also has an inbox in the console that works without any setup.

## What a message can be

Every message has a state, and the states are kept apart on purpose. A message that went nowhere is never shown as sent.

| State | What it means | What it does not mean |
|---|---|---|
| queued | Stored and waiting to be sent, or waiting for the next try | Nothing has reached anybody yet |
| accepted | The transport took it: a mail server answered 250, Slack answered `ok`, a webhook answered 2xx, PagerDuty answered 202 | The person has it. A mail server that accepts a message can still put it in a spam folder or fail to deliver it later. |
| delivered | The receiver confirmed it in a way datactl can check: a webhook receiver sent a signed receipt, or a message was stored in a person's inbox | The person has seen it |
| read | The person opened it in the console | |
| failed | It will not be sent. The reason is stored, for example `receiver_not_found`, `tls_verification_failed` or `no_verified_contact` | |
| expired | It was no longer useful when its time ran out, so it was not sent, or it was never opened | |

Mail, Slack, Teams and PagerDuty stop at accepted. Only signed webhooks can reach delivered on their own, and only the inbox can reach read.

A message to a shared channel (a team room) never counts as having told a person. A case that must be seen by its owner has to reach the owner's inbox or a personal channel; the room is extra.

### Repeats, never losses

If datactl stops after it sent a message and before it wrote that down, it sends the message again when it restarts. The message carries the same message ID, so a receiver can drop the copy:

- mail: the `Message-ID` header and an identical message body,
- webhook: the `id` field and the `Datactl-Message-Id` header,
- PagerDuty: a `dedup_key` made from what the message is about, so a repeated trigger changes nothing,
- Slack and Teams have no message ID. A repeat shows up twice in the room.

### Retries

A temporary problem (a timeout, a dropped connection, a 4xx mail answer, HTTP 408, 429 or 5xx) is tried again after 30 seconds, 2 minutes, 10 minutes, 30 minutes and 2 hours. At most six attempts are made. `Retry-After` from the receiver is honoured, up to six hours. A permanent problem (a mail answer 5xx, HTTP 400, 401, 403, 404, a certificate that cannot be verified, a redirect) is not retried. A message that would expire before its next attempt expires at once.

When mail goes to several recipients, each recipient is judged on its own. Recipients whose server took the message are not sent it again. Recipients that asked to wait are tried again. If some refused for good and others took it, the message is accepted and says how many refused.

## Channels

Use `POST /api/v1/notify/channels` (the console calls the same operations). You need the `settings.manage` permission and a fresh second factor to add a channel, change where it connects to or its secret, or delete it.

Every channel is **personal** or **shared**.

- A *personal* channel is for addresses that belong to people. Each person adds and confirms their own address (see Contact points). Mail and webhook channels can be personal. A personal webhook is the way to text messages, push services and pagers: the request names the person's address in `to`, and your gateway decides what to do with it. Give people who are on call a second channel, so that a broken mail server does not silence them.
- A *shared* channel is one destination for a team: a mailing list, a Slack room, a PagerDuty service.

Secrets are sealed with the tenant's key, or you can keep them outside datactl and give a reference such as `file:/etc/datactl/secrets/mail`; see [secrets.md](secrets.md). They are never shown again. The channel shows only whether a secret is set.

Each channel connects to exactly one host and port. It refuses to connect to a loopback, private or link-local address (the check uses the address that the name resolves to at the moment of connecting, so a name that changes its answer cannot lead into your network). If the destination is inside your network on purpose, switch on **allow private addresses** for that channel only. Redirects are never followed.

Use **Send test message** on a channel. It goes through the same path as every other message. The channel's status shows the last success and the last failure.

### Mail (SMTP)

Least rights: a mail account that may send as one address, and nothing else.

| Setting | Meaning |
|---|---|
| host, port | The mail server. Port 465 with `tls`, 587 with `starttls`. |
| security | `tls` connects with TLS at once. `starttls` requires the server to offer it and never falls back to clear text. `none` needs **allow clear text** and cannot be combined with a username or password. |
| username, password | AUTH PLAIN or AUTH LOGIN, only inside TLS. |
| from, from name | The sender. Plain ASCII address. |
| to | For a shared channel: the addresses of the team. |
| CA certificate | Optional PEM file to trust instead of the system's authorities, for a private mail server. |

The certificate and the host name are always verified. There is no switch to turn that off. The message has a plain text part and a simple HTML part, an encoded subject for any language, a stable `Message-ID`, and `Auto-Submitted: auto-generated`. Addresses must be plain ASCII; internationalised addresses are refused when you add them.

### Signed webhook

Least rights: an address that accepts a POST with a JSON body.

datactl sends:

```json
{
  "id": "ntf_01k…",           
  "time": "2026-12-25T13:00:00Z",
  "type": "datactl.notification",
  "event": "notify",
  "subject": "Case needs a decision",
  "text": "…",
  "link": "/cases/cas_01",
  "url": "https://datactl.example/cases/cas_01",
  "ref": {"type": "case", "id": "cas_01"},
  "severity": "high",
  "receipt_url": "https://datactl.example/api/v1/notify/receipts/ten_…/ntf_…"
}
```

with the headers `Datactl-Signature: t=<unix time>,v1=<hex HMAC-SHA256 of "<t>." + body>` and `Datactl-Message-Id`. Answers are read up to 64 KiB. The shared secret is made by datactl when you do not give one, and shown once.

**Verifying a signature.** Check the timestamp (five minutes is a sensible window), compute the HMAC of `"<t>." + raw body` with the secret, and compare in constant time. In Go:

```go
func verify(secret, header string, body []byte) bool {
	var t, sig string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			t = v
		case "v1":
			sig = v
		}
	}
	ts, err := strconv.ParseInt(t, 10, 64)
	if err != nil || time.Since(time.Unix(ts, 0)).Abs() > 5*time.Minute {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(t + "."))
	m.Write(body)
	want := hex.EncodeToString(m.Sum(nil))
	return hmac.Equal([]byte(want), []byte(sig))
}
```

In Python:

```python
import hmac, hashlib, time

def verify(secret: str, header: str, body: bytes) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    t, sig = parts.get("t", ""), parts.get("v1", "")
    if not t.isdigit() or abs(time.time() - int(t)) > 300:
        return False
    want = hmac.new(secret.encode(), t.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig)
```

**Confirming receipt.** To make a message *delivered*, answer with the header `Datactl-Receipt: t=<unix>,v1=<hmac>` where the HMAC is made in the same way over `"<t>." + "receipt:" + id`. If you cannot answer at once, send the same header later with `POST` to the `receipt_url`; the signature replaces a sign-in. Receiving a receipt is safe to repeat.

**Rotating the secret.** Rotate in the console or with `POST …/channels/{id}/rotate`. For 24 hours messages carry two signatures: `Datactl-Signature` made with the new secret and `Datactl-Signature-Previous` made with the old one, and receipts made with either are accepted. Switch your receiver to the new secret during that time. After the overlap the old secret is deleted.

### Slack

Create an app with an incoming webhook for one channel in the Slack workspace ("Incoming Webhooks", least rights: it can only post to the channel you pick). Paste the webhook address as the secret `url`. The address contains a token, so datactl keeps it sealed. A mention or link in the message text is made harmless by escaping `&`, `<` and `>`.

### Microsoft Teams

Microsoft retired Office 365 connector webhooks in May 2026. Create a **Workflow** with the trigger "When a Teams webhook request is received" and post to the chat or channel you want. Paste the workflow's address as the secret `url`. datactl sends an Adaptive Card. The card shows text only; markdown and mentions in message text are escaped.

### PagerDuty

Add an *Events API v2* integration to a service and copy its integration key into the secret `routing_key`. datactl sends `trigger`, `acknowledge` and `resolve` events with a `dedup_key` that comes from what the message is about, so a resolve closes the incident that the trigger opened. The endpoint is `https://events.pagerduty.com/v2/enqueue` unless you set another one.

## Contact points

A person chooses a personal channel (`GET /api/v1/notify/personal-channels`) and enters an address. datactl sends a six digit code to that address, and only that. Until the code is entered the address receives nothing else. The code works for 15 minutes, five wrong tries end it, at most five codes an hour can be asked for and at least 30 seconds must pass between them. Codes are stored only as a keyed hash. A sealed copy exists only until the message that carries it has been sent.

`GET /api/v1/notify/overview` lists everybody who has no verified address on any personal channel. For them the inbox is the only way, so a case that needs a person to act should not rely on mail alone.

## The inbox

Every signed-in person has an inbox with an unread count, links to what a message is about, mark one as read, and mark all as read. Only the person sees their own messages. A message in the inbox is *delivered* when it is stored and *read* when the person opens it. A message that nobody opens stays delivered; it is never reported as read.

## When something does not arrive

1. Open the channel. The **status** is `ok`, `degraded`, `failing`, `untested` or `disabled`, with the last success, the last failure and a safe reason.
2. Look at the delivery of the message. The state and `error_code` say where it stopped.

| Code | Meaning | What to do |
|---|---|---|
| `tls_verification_failed` | The receiver's certificate is not signed by a trusted authority or is for another name | Fix the certificate or give the channel the right CA certificate. Do not look for a switch to skip the check. |
| `destination_not_allowed` | The name resolves to a private, loopback or link-local address, or leaves the configured destination | If the destination is really inside your network, allow private addresses for this channel |
| `starttls_unavailable` | The mail server does not offer STARTTLS | Enable it on the server or use another port. datactl never sends a password in clear text. |
| `smtp_auth_refused` | The mail server refused the account | Check the username and password |
| `smtp_recipient_refused` | Every recipient was refused for good | Check the addresses |
| `smtp_answer_lost` | The connection ended before the mail server answered. The message may have arrived and is sent again with the same Message-ID | Nothing, unless it repeats |
| `rate_limited`, `receiver_busy`, `receiver_error`, `timeout`, `connection_failed` | Temporary. datactl tries again | Check the receiver if it persists |
| `receiver_not_found` | The address no longer exists (404 or 410). Slack and Teams addresses stop working when the app or workflow is removed | Create a new webhook and use **Change target** |
| `receiver_refused_credentials` | 401 or 403 | Check the secret or the permissions of the integration |
| `redirect_refused` | The receiver answered with a redirect. Redirects are never followed | Use the final address |
| `no_verified_contact` | The person has no verified address on this personal channel | Ask them to add and confirm one |
| `channel_disabled`, `channel_deleted` | The channel was switched off or removed | Enable it or send through another channel |

The overview shows a sentence for each channel that needs attention, for example "3 deliveries failed in the last hour on channel Ops mail". Other parts of datactl, such as cases, hear about every new state and can escalate to another channel when a delivery failed.

## What was tested against what

Details of the provider formats were checked against the providers' public documentation in December 2026:

- Slack incoming webhooks: <https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks> (read 2026-12-25): JSON with `text` and optional `blocks`, answer 200 `ok`, errors `invalid_payload`, `no_text`, `invalid_token`, `no_service`. The page does not describe rate limits, `Retry-After` or escaping; the use of HTTP 429 with `Retry-After` and of `&amp; &lt; &gt;` escaping follows Slack's general rate-limit and formatting documentation, which was not re-read for this page.
- Microsoft Teams: <https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook> (page updated 2026-10-28, read 2026-12-25): Office 365 connectors retired in May 2026, Workflows webhook accepts a `message` with an Adaptive Card attachment, 28 KB limit, throttling at four requests a second.
- PagerDuty Events API v2: <https://docs.pagerduty.com/developer/events-api-v2-overview> (read 2026-12-25): `routing_key`, `summary`, `source` and `severity` (info, warning, error, critical), 202 accepted, 400 invalid, 429 and 5xx retry, 512 KB limit. The page does not list the endpoint or the `dedup_key` rules; `https://events.pagerduty.com/v2/enqueue`, `event_action` and `dedup_key` come from PagerDuty's Send Event reference, which was not re-read for this page.

No message was ever sent to a real provider. Mail, signed webhooks, Slack, Teams and PagerDuty were tested only against stand-in receivers that run on the same machine (`lab/receivers`, which shares no code with datactl, and small receivers inside the tests). They prove datactl's behaviour: formats, signatures, retries, repeats, certificate checks. They cannot prove that a provider accepts a message today, so use **Send test message** after you add each channel.
