package agent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type frame struct{ event, data string }

// readFrames yields SSE events or, for NDJSON, one frame per line.
func readFrames(r io.Reader, ndjson bool, fn func(frame) error) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 64<<20)
	n := 0
	var ev string
	for sc.Scan() {
		line := sc.Text()
		if ndjson {
			if strings.TrimSpace(line) != "" {
				n++
				if err := fn(frame{data: line}); err != nil {
					return n, err
				}
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "event:"):
			ev = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			n++
			if err := fn(frame{event: ev, data: strings.TrimSpace(strings.TrimPrefix(line, "data:"))}); err != nil {
				return n, err
			}
		case line == "":
			ev = ""
		}
	}
	return n, sc.Err()
}

// readStream assembles the answer from a streamed body of the given style. A
// stream that ends without its completion marker is an error: the connection
// was cut.
func readStream(r io.Reader, api string, seen *ModelSeen) (string, error) {
	var sb strings.Builder
	done := false
	cr := &countReader{r: r}
	n, err := readFrames(cr, api == "ollama", func(f frame) error {
		if f.data == "[DONE]" {
			done = true
			return nil
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(f.data), &v); err != nil {
			return fmt.Errorf("stream frame is not JSON")
		}
		switch api {
		case "openai", "":
			if cs, ok := v["choices"].([]any); ok && len(cs) > 0 {
				c, _ := cs[0].(map[string]any)
				if d, ok := c["delta"].(map[string]any); ok {
					if s, ok := d["content"].(string); ok {
						sb.WriteString(s)
					}
				}
				if fr, ok := c["finish_reason"].(string); ok {
					seen.FinishReason = fr
				}
			}
			if u, ok := v["usage"]; ok && u != nil {
				seen.Usage, _ = json.Marshal(u)
			}
		case "openai-responses":
			switch v["type"] {
			case "response.output_text.delta":
				if s, ok := v["delta"].(string); ok {
					sb.WriteString(s)
				}
			case "response.completed":
				done = true
				if r, ok := v["response"].(map[string]any); ok {
					seen.Usage, _ = json.Marshal(r["usage"])
					seen.FinishReason, _ = r["status"].(string)
				}
			}
		case "anthropic":
			switch v["type"] {
			case "content_block_delta":
				if d, ok := v["delta"].(map[string]any); ok {
					if s, ok := d["text"].(string); ok {
						sb.WriteString(s)
					}
				}
			case "message_delta":
				if d, ok := v["delta"].(map[string]any); ok {
					seen.FinishReason, _ = d["stop_reason"].(string)
				}
				seen.Usage, _ = json.Marshal(v["usage"])
			case "message_stop":
				done = true
			case "error":
				return fmt.Errorf("stream carried an error event")
			}
		case "ollama":
			if m, ok := v["message"].(map[string]any); ok {
				if s, ok := m["content"].(string); ok {
					sb.WriteString(s)
				}
			}
			if d, _ := v["done"].(bool); d {
				done = true
				seen.FinishReason, _ = v["done_reason"].(string)
			}
		}
		return nil
	})
	seen.Events, seen.ResponseBytes = n, cr.n
	if err != nil {
		return sb.String(), fmt.Errorf("stream broke after %d events: %w", n, err)
	}
	if !done && seen.FinishReason == "" {
		return sb.String(), fmt.Errorf("stream ended without a completion marker after %d events", n)
	}
	return sb.String(), nil
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func readWhole(b []byte, api string, seen *ModelSeen) (string, error) {
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return "", fmt.Errorf("response is not JSON")
	}
	if u, ok := v["usage"]; ok {
		seen.Usage, _ = json.Marshal(u)
	}
	switch api {
	case "openai", "":
		cs, _ := v["choices"].([]any)
		if len(cs) == 0 {
			return "", fmt.Errorf("response has no choices")
		}
		c, _ := cs[0].(map[string]any)
		seen.FinishReason, _ = c["finish_reason"].(string)
		m, _ := c["message"].(map[string]any)
		s, _ := m["content"].(string)
		return s, nil
	case "openai-responses":
		seen.FinishReason, _ = v["status"].(string)
		var sb strings.Builder
		outs, _ := v["output"].([]any)
		for _, o := range outs {
			om, _ := o.(map[string]any)
			cs, _ := om["content"].([]any)
			for _, c := range cs {
				cm, _ := c.(map[string]any)
				if s, ok := cm["text"].(string); ok {
					sb.WriteString(s)
				}
			}
		}
		return sb.String(), nil
	case "anthropic":
		seen.FinishReason, _ = v["stop_reason"].(string)
		var sb strings.Builder
		cs, _ := v["content"].([]any)
		for _, c := range cs {
			cm, _ := c.(map[string]any)
			if s, ok := cm["text"].(string); ok {
				sb.WriteString(s)
			}
		}
		return sb.String(), nil
	case "ollama":
		seen.FinishReason, _ = v["done_reason"].(string)
		m, _ := v["message"].(map[string]any)
		s, _ := m["content"].(string)
		return s, nil
	}
	return "", fmt.Errorf("unknown api style %q", api)
}
