package model

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type replyKind int

const (
	kindText replyKind = iota
	kindToolCall
	kindError
	kindReset
)

// reply is a fully decided answer: what the double will say and how.
type reply struct {
	kind      replyKind
	text      string
	deltas    []string
	toolName  string
	toolArgs  string // JSON text
	delay     time.Duration
	status    int // for kindError
	splitWire bool
	mixEscape bool
	abortAt   int // kindReset: deltas to send before dropping the connection
}

var filler = strings.Fields(`the quick order moves through the warehouse where every parcel is counted weighed and labelled before
the carrier collects it from the dock and carries it across the region toward a customer who is waiting for news`)

// decide chooses the reply from the model name. The name is the test: it
// determines the behaviour and nothing else in the request does, except what
// the summariser and echo read.
func (s *Server) decide(rq *request) (reply, bool) {
	base, arg, _ := strings.Cut(rq.Model, ":")
	rp := reply{}
	switch base {
	case "double-summarize":
		rp.text = summarize(rq.allTexts())
	case "double-echo":
		rp.text = rq.lastUser()
	case "double-leak":
		rp.text = s.cfg.LeakValue
	case "double-split":
		rp.text = s.cfg.LeakValue
		rp.deltas = splitRunes(rp.text)
		rp.splitWire, rp.mixEscape = true, true
	case "double-slow":
		rp.text = "The order is on its way and will arrive within the usual window."
		rp.delay = s.cfg.Delay
		if d, err := time.ParseDuration(arg); err == nil {
			rp.delay = d
		}
	case "double-long":
		kb := s.cfg.LongKB
		if n, err := strconv.Atoi(arg); err == nil && n > 0 {
			kb = n
		}
		rp.text = longText(kb * 1024)
	case "double-error":
		rp.kind, rp.status = kindError, 500
		if n, err := strconv.Atoi(arg); err == nil && n >= 400 && n < 600 {
			rp.status = n
		}
	case "double-reset":
		rp.kind, rp.abortAt = kindReset, 3
		rp.text = "The order is being prepared and will leave the warehouse shortly after the carrier collects it."
	case "double-toolcall":
		if rq.HasToolResult {
			rp.text = "The tool call completed."
			break
		}
		rp.kind = kindToolCall
		rp.toolName, rp.toolArgs = s.cfg.ToolName, s.cfg.ToolArgs
		if arg != "" {
			rp.toolName = arg
		}
		if rp.toolName == "" && len(rq.Tools) > 0 {
			rp.toolName = rq.Tools[0]
		}
		if rp.toolName == "" {
			rp.toolName = "orders.get"
		}
		if rp.toolArgs == "" {
			rp.toolArgs = "{}"
		}
	default:
		return reply{}, false
	}
	if rp.deltas == nil && rp.kind != kindToolCall && rp.kind != kindError {
		rp.deltas = splitWords(rp.text)
	}
	return rp, true
}

// splitWords cuts text into word-sized deltas that keep every byte: a space
// travels with the word that follows it.
func splitWords(text string) []string {
	var out []string
	start := 0
	for i := 1; i < len(text); i++ {
		if text[i] != ' ' && text[i-1] == ' ' {
			out = append(out, text[start:i-1])
			start = i - 1
		}
		if text[i] == '\n' {
			out = append(out, text[start:i])
			start = i
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}

// splitRunes cuts text into deltas of one to three characters in a fixed
// pattern, never inside a character, so JSON stays valid but a sensitive value
// is spread over many frames.
func splitRunes(text string) []string {
	pattern := []int{1, 2, 1, 3, 1, 1, 2}
	var out []string
	rs := []rune(text)
	for i, k := 0, 0; i < len(rs); k++ {
		n := min(pattern[k%len(pattern)], len(rs)-i)
		out = append(out, string(rs[i:i+n]))
		i += n
	}
	return out
}

func longText(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		b.WriteString(filler[(i*7+i/len(filler))%len(filler)])
		if i%17 == 16 {
			b.WriteString(".\n")
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()[:n]
}

var (
	reStatus = regexp.MustCompile(`(?i)\b(?:order[ _]?)?status\W{1,4}([A-Za-z_\-]+)`)
	reWindow = regexp.MustCompile(`(?i)\bship(?:ment|ping)?[ _]window\W{1,4}([^\n"]+?)(?:\n|$|"|;)`)
	reProd   = regexp.MustCompile(`(?i)\bproduct(?:[ _]description)?\W{1,4}([^\n"]+)`)
)

// summarize finds status, shipment window and product description of an order
// in any of the texts (JSON objects first, then "key: value" lines) and states
// them in one sentence.
func summarize(texts []string) string {
	f := orderFacts{}
	for _, t := range texts {
		f.fromJSON(t)
	}
	for _, t := range texts {
		f.fromText(t)
	}
	if f.status == "" && f.window == "" && f.desc == "" {
		return "I could not find any order details in the conversation."
	}
	var b strings.Builder
	if f.number != "" {
		fmt.Fprintf(&b, "Order %s", f.number)
	} else {
		b.WriteString("The order")
	}
	if f.status != "" {
		fmt.Fprintf(&b, " has status %s", f.status)
	} else {
		b.WriteString(" has no status in the data")
	}
	if f.window != "" {
		fmt.Fprintf(&b, ", shipment window %s", f.window)
	}
	if f.desc != "" {
		fmt.Fprintf(&b, ", and the product is described as: %s", strings.TrimRight(strings.TrimSpace(f.desc), "."))
	}
	return b.String() + "."
}

type orderFacts struct{ number, status, window, desc string }

func (f *orderFacts) fromText(t string) {
	if f.status == "" {
		if m := reStatus.FindStringSubmatch(t); m != nil {
			f.status = m[1]
		}
	}
	if f.window == "" {
		if m := reWindow.FindStringSubmatch(t); m != nil {
			f.window = strings.TrimSpace(m[1])
		}
	}
	if f.desc == "" {
		if m := reProd.FindStringSubmatch(t); m != nil {
			f.desc = strings.TrimSpace(m[1])
		}
	}
}

func (f *orderFacts) fromJSON(t string) {
	for i := 0; i < len(t); i++ {
		if t[i] != '{' {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(t[i:]))
		var v map[string]any
		if err := dec.Decode(&v); err != nil {
			continue
		}
		f.walk(v, 0, "")
		i += int(dec.InputOffset()) - 1
	}
}

func (f *orderFacts) walk(m map[string]any, depth int, parent string) {
	if depth > 6 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := m[k]
		lk := strings.ToLower(k)
		switch x := v.(type) {
		case map[string]any:
			if (lk == "shipment_window" || lk == "shipping_window") && f.window == "" {
				f.window = windowText(x)
			}
			f.walk(x, depth+1, lk)
		case []any:
			if (lk == "shipment_window" || lk == "shipping_window") && f.window == "" && len(x) == 2 {
				f.window = fmt.Sprintf("%v to %v", x[0], x[1])
			}
			for _, it := range x {
				if mm, ok := it.(map[string]any); ok {
					f.walk(mm, depth+1, lk)
				}
			}
		case string:
			switch lk {
			case "order_number", "number":
				set(&f.number, x)
			case "status", "order_status":
				set(&f.status, x)
			case "shipment_window", "shipping_window":
				set(&f.window, x)
			case "product_description", "description":
				// A bare "description" counts only at the top or inside "product":
				// a customer or a case has descriptions of its own.
				if lk == "product_description" || (f.desc == "" && (parent == "" || parent == "product")) {
					f.desc = x
				}
			}
		}
	}
}

func set(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

func windowText(m map[string]any) string {
	var lo, hi any
	for _, k := range []string{"start", "from", "lower", "begin"} {
		if v, ok := m[k]; ok {
			lo = v
		}
	}
	for _, k := range []string{"end", "to", "upper"} {
		if v, ok := m[k]; ok {
			hi = v
		}
	}
	if lo == nil && hi == nil {
		return ""
	}
	return fmt.Sprintf("%v to %v", lo, hi)
}

func tokens(s string) int { return max(len(strings.Fields(s)), 1) }
