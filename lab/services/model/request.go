package model

import (
	"encoding/json"
	"strings"
)

// API names the wire protocol of a request.
type API string

// The protocols the double speaks.
const (
	APIChat       API = "chat"
	APIResponses  API = "responses"
	APIEmbeddings API = "embeddings"
	APIMessages   API = "messages"
	APIOllama     API = "ollama"
)

type message struct {
	Role string
	Text string
}

// request is the part of a model request the double needs.
type request struct {
	API           API
	Model         string
	Stream        bool
	IncludeUsage  bool
	Messages      []message
	Tools         []string
	Inputs        []string
	HasToolResult bool
}

func (r *request) lastUser() string {
	for i := len(r.Messages) - 1; i >= 0; i-- {
		if r.Messages[i].Role == "user" {
			return r.Messages[i].Text
		}
	}
	return ""
}

func (r *request) allTexts() []string {
	out := make([]string, 0, len(r.Messages))
	for _, m := range r.Messages {
		out = append(out, m.Text)
	}
	return out
}

func (r *request) promptWords() int {
	n := 0
	for _, m := range r.Messages {
		n += len(strings.Fields(m.Text))
	}
	for _, s := range r.Inputs {
		n += len(strings.Fields(s))
	}
	return max(n, 1)
}

// parseRequest reads a JSON request body of the given protocol. Unknown or
// unreadable content simply yields fewer messages.
func parseRequest(api API, body []byte) (*request, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	rq := &request{API: api}
	_ = json.Unmarshal(raw["model"], &rq.Model)
	var stream *bool
	_ = json.Unmarshal(raw["stream"], &stream)
	if api == APIOllama {
		rq.Stream = stream == nil || *stream // Ollama streams unless told not to
	} else {
		rq.Stream = stream != nil && *stream
	}
	var so struct {
		IncludeUsage bool `json:"include_usage"`
	}
	_ = json.Unmarshal(raw["stream_options"], &so)
	rq.IncludeUsage = so.IncludeUsage

	var tools []map[string]any
	_ = json.Unmarshal(raw["tools"], &tools)
	for _, t := range tools {
		if n, ok := t["name"].(string); ok {
			rq.Tools = append(rq.Tools, n)
		} else if f, ok := t["function"].(map[string]any); ok {
			if n, ok := f["name"].(string); ok {
				rq.Tools = append(rq.Tools, n)
			}
		}
	}
	switch api {
	case APIEmbeddings:
		var in any
		_ = json.Unmarshal(raw["input"], &in)
		switch v := in.(type) {
		case string:
			rq.Inputs = []string{v}
		case []any:
			for _, x := range v {
				if s, ok := x.(string); ok {
					rq.Inputs = append(rq.Inputs, s)
				} else {
					b, _ := json.Marshal(x)
					rq.Inputs = append(rq.Inputs, string(b))
				}
			}
		}
	case APIResponses:
		var ins string
		if json.Unmarshal(raw["instructions"], &ins) == nil && ins != "" {
			rq.Messages = append(rq.Messages, message{"system", ins})
		}
		var in any
		_ = json.Unmarshal(raw["input"], &in)
		switch v := in.(type) {
		case string:
			rq.Messages = append(rq.Messages, message{"user", v})
		case []any:
			for _, it := range v {
				m, ok := it.(map[string]any)
				if !ok {
					continue
				}
				switch m["type"] {
				case "function_call_output":
					rq.HasToolResult = true
					rq.Messages = append(rq.Messages, message{"tool", contentText(m["output"])})
				case "function_call":
				default:
					role, _ := m["role"].(string)
					rq.Messages = append(rq.Messages, message{role, contentText(m["content"])})
				}
			}
		}
	default: // chat, messages, ollama
		var sys any
		if json.Unmarshal(raw["system"], &sys) == nil && sys != nil {
			rq.Messages = append(rq.Messages, message{"system", contentText(sys)})
		}
		var msgs []map[string]any
		_ = json.Unmarshal(raw["messages"], &msgs)
		for _, m := range msgs {
			role, _ := m["role"].(string)
			if role == "tool" {
				rq.HasToolResult = true
			}
			if blocks, ok := m["content"].([]any); ok {
				for _, b := range blocks {
					if bm, ok := b.(map[string]any); ok && bm["type"] == "tool_result" {
						rq.HasToolResult = true
					}
				}
			}
			rq.Messages = append(rq.Messages, message{role, contentText(m["content"])})
		}
	}
	return rq, nil
}

// contentText flattens message content: strings, text parts and tool results.
// Attachments (files, images) are not text and are skipped.
func contentText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, it := range c {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			switch m["type"] {
			case "text", "input_text", "output_text":
				if s, ok := m["text"].(string); ok {
					parts = append(parts, s)
				}
			case "tool_result":
				parts = append(parts, contentText(m["content"]))
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if s, ok := c["text"].(string); ok {
			return s
		}
	}
	return ""
}
