package notify

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// Message formats of the chat and paging providers. They were written against
// the providers' public documentation (see docs/operators/notifications.md)
// and are tested only against stand-in receivers.

func shorten(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func titleLine(j httpJob) string {
	t := j.delivery.Subject
	switch j.delivery.Event {
	case "resolve":
		t = "Resolved: " + t
	case "acknowledge":
		t = "Acknowledged: " + t
	}
	return "[" + strings.ToUpper(j.delivery.Severity) + "] " + t
}

// slackEscape escapes the three characters that Slack treats as control
// characters, so that message text can never become a mention or a link.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func slackBody(j httpJob) []byte {
	fallback := slackEscape.Replace(titleLine(j))
	blocks := []any{
		map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": "*" + slackEscape.Replace(shorten(titleLine(j), 300)) + "*"}},
	}
	if j.text != "" {
		blocks = append(blocks, map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": slackEscape.Replace(shorten(j.text, 2800))}})
	}
	ctx := []any{map[string]any{"type": "mrkdwn", "text": "Severity: " + j.delivery.Severity}}
	if j.delivery.Ref.ID != "" {
		ctx = append(ctx, map[string]any{"type": "mrkdwn", "text": slackEscape.Replace(shorten(j.delivery.Ref.Type+" "+j.delivery.Ref.ID, 200))})
	}
	if u := j.absolute(); u != "" {
		ctx = append(ctx, map[string]any{"type": "mrkdwn", "text": "<" + u + "|Open in datactl>"})
	}
	blocks = append(blocks, map[string]any{"type": "context", "elements": ctx})
	b, _ := json.Marshal(map[string]any{"text": fallback, "blocks": blocks})
	return b
}

// teamsEscape stops card text from being read as markdown or a mention.
var teamsEscape = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`, "#", `\#`, "`", "\\`", "~", `\~`, "<", "&lt;", ">", "&gt;", "|", `\|`)

func teamsBody(j httpJob) []byte {
	body := []any{
		map[string]any{"type": "TextBlock", "text": teamsEscape.Replace(shorten(titleLine(j), 300)), "weight": "Bolder", "size": "Medium", "wrap": true},
	}
	if j.text != "" {
		body = append(body, map[string]any{"type": "TextBlock", "text": teamsEscape.Replace(shorten(j.text, 4000)), "wrap": true})
	}
	facts := []any{map[string]any{"title": "Severity", "value": j.delivery.Severity}}
	if j.delivery.Ref.ID != "" {
		facts = append(facts, map[string]any{"title": "About", "value": teamsEscape.Replace(shorten(j.delivery.Ref.Type+" "+j.delivery.Ref.ID, 200))})
	}
	body = append(body, map[string]any{"type": "FactSet", "facts": facts})
	card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
	if u := j.absolute(); u != "" {
		card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in datactl", "url": u}}
	}
	b, _ := json.Marshal(map[string]any{"type": "message", "attachments": []any{
		map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card}}})
	return b
}

// PagerDutyDedupKey names the incident that a reference stands for, so that
// a later acknowledge or resolve reaches the incident that a trigger opened.
func PagerDutyDedupKey(ref Ref, key string) string {
	k := "datactl-" + key
	if ref.ID != "" {
		k = "datactl-" + ref.Type + "-" + ref.ID
	}
	return shorten(k, 255)
}

func pagerDutyBody(j httpJob) []byte {
	action := map[string]string{"notify": "trigger", "acknowledge": "acknowledge", "resolve": "resolve"}[j.delivery.Event]
	m := map[string]any{"routing_key": j.secrets["routing_key"], "event_action": action, "dedup_key": PagerDutyDedupKey(j.delivery.Ref, j.delivery.Key)}
	if action == "trigger" {
		sev := map[string]string{"critical": "critical", "high": "error", "medium": "warning", "low": "info", "info": "info"}[j.delivery.Severity]
		details := map[string]any{"message_id": j.delivery.ID, "text": shorten(j.text, 2000)}
		if j.delivery.Ref.ID != "" {
			details["ref"] = j.delivery.Ref
		}
		m["payload"] = map[string]any{"summary": shorten(j.delivery.Subject, 1024), "source": "datactl", "severity": sev,
			"timestamp": j.created.UTC().Format("2006-01-02T15:04:05.000Z"), "custom_details": details}
		if u := j.absolute(); u != "" {
			m["links"] = []any{map[string]any{"href": u, "text": "Open in datactl"}}
		}
	}
	b, _ := json.Marshal(m)
	return b
}
