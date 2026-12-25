package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
	"unicode/utf16"

	"github.com/ctlplne/datactl/lab/services/capture"
)

func marshal(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n")
}

// asciiJSON escapes every non-ASCII character as \uXXXX (surrogate pairs for
// characters outside the basic plane), so a stream carries JSON escapes.
func asciiJSON(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		switch {
		case r < 0x80:
			out.WriteRune(r)
		case r >= 0x10000:
			a, c := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, a, c)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.Bytes()
}

type usage struct{ in, out int }

func (s *Server) usage(rq *request, rp reply) usage {
	n := tokens(rp.text)
	if rp.kind == kindToolCall {
		n = tokens(rp.toolArgs) + 2
	}
	return usage{in: rq.promptWords(), out: n}
}

func (s *Server) toolCallID(id string) string { return "call_" + id[:16] }

func (s *Server) chatBody(rq *request, rp reply, id string) []byte {
	u := s.usage(rq, rp)
	msg := map[string]any{"role": "assistant", "content": rp.text, "refusal": nil}
	finish := "stop"
	if rp.kind == kindToolCall {
		finish = "tool_calls"
		msg["content"] = nil
		msg["tool_calls"] = []any{map[string]any{
			"id": s.toolCallID(id), "type": "function",
			"function": map[string]any{"name": rp.toolName, "arguments": rp.toolArgs},
		}}
	}
	return marshal(map[string]any{
		"id": "chatcmpl-" + id, "object": "chat.completion", "created": s.cfg.Created, "model": rq.Model,
		"system_fingerprint": "fp_double",
		"choices":            []any{map[string]any{"index": 0, "message": msg, "logprobs": nil, "finish_reason": finish}},
		"usage":              map[string]any{"prompt_tokens": u.in, "completion_tokens": u.out, "total_tokens": u.in + u.out},
	})
}

func (s *Server) responsesObject(rq *request, rp reply, id, status string) map[string]any {
	u := s.usage(rq, rp)
	var output []any
	if status == "completed" {
		if rp.kind == kindToolCall {
			output = []any{s.fnItem(rp, id, "completed", rp.toolArgs)}
		} else {
			output = []any{s.msgItem(id, "completed", rp.text)}
		}
	} else {
		output = []any{}
	}
	obj := map[string]any{
		"id": "resp_" + id, "object": "response", "created_at": s.cfg.Created, "status": status,
		"model": rq.Model, "output": output, "parallel_tool_calls": true, "tool_choice": "auto",
		"error": nil, "incomplete_details": nil,
	}
	if status == "completed" {
		obj["usage"] = map[string]any{"input_tokens": u.in, "output_tokens": u.out, "total_tokens": u.in + u.out}
	}
	return obj
}

func (s *Server) msgItem(id, status, text string) map[string]any {
	content := []any{}
	if status == "completed" {
		content = []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}
	}
	return map[string]any{"id": "msg_" + id, "type": "message", "status": status, "role": "assistant", "content": content}
}

func (s *Server) fnItem(rp reply, id, status, args string) map[string]any {
	return map[string]any{"id": "fc_" + id, "type": "function_call", "status": status,
		"call_id": s.toolCallID(id), "name": rp.toolName, "arguments": args}
}

func (s *Server) responsesBody(rq *request, rp reply, id string) []byte {
	return marshal(s.responsesObject(rq, rp, id, "completed"))
}

func (s *Server) messagesBody(rq *request, rp reply, id string) []byte {
	u := s.usage(rq, rp)
	var content []any
	stop := "end_turn"
	if rp.kind == kindToolCall {
		stop = "tool_use"
		content = []any{map[string]any{"type": "tool_use", "id": "toolu_" + id[:16], "name": rp.toolName, "input": json.RawMessage(rp.toolArgs)}}
	} else {
		content = []any{map[string]any{"type": "text", "text": rp.text}}
	}
	return marshal(map[string]any{
		"id": "msg_" + id, "type": "message", "role": "assistant", "model": rq.Model,
		"content": content, "stop_reason": stop, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": u.in, "output_tokens": u.out},
	})
}

func (s *Server) createdAt() string {
	return time.Unix(s.cfg.Created, 0).UTC().Format(time.RFC3339Nano)
}

func (s *Server) ollamaBody(rq *request, rp reply) []byte {
	u := s.usage(rq, rp)
	msg := map[string]any{"role": "assistant", "content": rp.text}
	if rp.kind == kindToolCall {
		msg["content"] = ""
		msg["tool_calls"] = []any{map[string]any{"function": map[string]any{"name": rp.toolName, "arguments": json.RawMessage(rp.toolArgs)}}}
	}
	return marshal(map[string]any{
		"model": rq.Model, "created_at": s.createdAt(), "message": msg, "done": true, "done_reason": "stop",
		"total_duration": 1000000, "load_duration": 100000, "prompt_eval_count": u.in,
		"prompt_eval_duration": 200000, "eval_count": u.out, "eval_duration": 700000,
	})
}

// sink writes stream frames with optional per-frame delay and wire cutting.
type sink struct {
	w        http.ResponseWriter
	f        http.Flusher
	r        *http.Request
	rp       reply
	frame    int
	nonASCII int
	cutAt    int
	pattern  []int
}

func (k *sink) sleep() bool {
	if k.rp.delay <= 0 {
		return true
	}
	t := time.NewTimer(k.rp.delay)
	defer t.Stop()
	select {
	case <-k.r.Context().Done():
		return false
	case <-t.C:
		return true
	}
}

func (k *sink) write(b []byte) {
	if !k.rp.splitWire {
		_, _ = k.w.Write(b)
		k.f.Flush()
		return
	}
	for len(b) > 0 {
		n := min(k.pattern[k.cutAt%len(k.pattern)], len(b))
		k.cutAt++
		_, _ = k.w.Write(b[:n])
		k.f.Flush()
		b = b[n:]
	}
}

// data writes one SSE frame (event name optional). In mixed mode every second
// frame is written with JSON escapes for all non-ASCII characters.
func (k *sink) data(event string, v any) {
	j := marshal(v)
	j = k.mix(j)
	k.frame++
	var b bytes.Buffer
	if event != "" {
		fmt.Fprintf(&b, "event: %s\n", event)
	}
	fmt.Fprintf(&b, "data: %s\n\n", j)
	k.write(b.Bytes())
}

// mix escapes every other frame that holds non-ASCII text, so a stream carries
// both raw multi-byte characters and JSON escapes of them.
func (k *sink) mix(j []byte) []byte {
	if !k.rp.mixEscape {
		return j
	}
	for _, c := range j {
		if c >= 0x80 {
			k.nonASCII++
			if k.nonASCII%2 == 1 {
				return asciiJSON(j)
			}
			return j
		}
	}
	return j
}

func (k *sink) line(v any) { // NDJSON
	j := k.mix(marshal(v))
	k.frame++
	k.write(append(j, '\n'))
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request, rq *request, rp reply, id string) {
	f, ok := w.(http.Flusher)
	if !ok {
		writeError(w, rq.API, 500, "server_error", "streaming unsupported")
		return
	}
	if rq.API == APIOllama {
		w.Header().Set("Content-Type", "application/x-ndjson")
	} else {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.WriteHeader(http.StatusOK)
	f.Flush()
	k := &sink{w: w, f: f, r: r, rp: rp, pattern: []int{1, 3, 2, 5, 1, 4, 7, 2}}
	u := s.usage(rq, rp)

	// fragments are the pieces of text, or of tool-call arguments, in order.
	frags := rp.deltas
	if rp.kind == kindToolCall {
		frags = chunk(rp.toolArgs, 7)
	}
	aborted := func(i int) bool {
		if rp.kind == kindReset && i >= rp.abortAt {
			capture.ResetConn(r)
			panic(http.ErrAbortHandler)
		}
		return false
	}
	each := func(fn func(i int, d string)) bool {
		for i, d := range frags {
			aborted(i)
			if !k.sleep() {
				return false
			}
			fn(i, d)
		}
		aborted(len(frags))
		return true
	}
	switch rq.API {
	case APIChat:
		chunkOf := func(delta map[string]any, finish any) map[string]any {
			return map[string]any{
				"id": "chatcmpl-" + id, "object": "chat.completion.chunk", "created": s.cfg.Created, "model": rq.Model,
				"system_fingerprint": "fp_double",
				"choices":            []any{map[string]any{"index": 0, "delta": delta, "logprobs": nil, "finish_reason": finish}},
			}
		}
		finish := "stop"
		if rp.kind == kindToolCall {
			finish = "tool_calls"
			k.data("", chunkOf(map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
				"index": 0, "id": s.toolCallID(id), "type": "function",
				"function": map[string]any{"name": rp.toolName, "arguments": ""}}}}, nil))
			if !each(func(_ int, d string) {
				k.data("", chunkOf(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": d}}}}, nil))
			}) {
				return
			}
		} else {
			k.data("", chunkOf(map[string]any{"role": "assistant", "content": "", "refusal": nil}, nil))
			if !each(func(_ int, d string) { k.data("", chunkOf(map[string]any{"content": d}, nil)) }) {
				return
			}
		}
		k.data("", chunkOf(map[string]any{}, finish))
		if rq.IncludeUsage {
			k.data("", map[string]any{
				"id": "chatcmpl-" + id, "object": "chat.completion.chunk", "created": s.cfg.Created, "model": rq.Model,
				"choices": []any{}, "usage": map[string]any{"prompt_tokens": u.in, "completion_tokens": u.out, "total_tokens": u.in + u.out},
			})
		}
		k.write([]byte("data: [DONE]\n\n"))
	case APIResponses:
		seq := 0
		ev := func(name string, m map[string]any) {
			m["type"] = name
			m["sequence_number"] = seq
			seq++
			k.data(name, m)
		}
		ev("response.created", map[string]any{"response": s.responsesObject(rq, rp, id, "in_progress")})
		ev("response.in_progress", map[string]any{"response": s.responsesObject(rq, rp, id, "in_progress")})
		if rp.kind == kindToolCall {
			ev("response.output_item.added", map[string]any{"output_index": 0, "item": s.fnItem(rp, id, "in_progress", "")})
			if !each(func(_ int, d string) {
				ev("response.function_call_arguments.delta", map[string]any{"item_id": "fc_" + id, "output_index": 0, "delta": d})
			}) {
				return
			}
			ev("response.function_call_arguments.done", map[string]any{"item_id": "fc_" + id, "output_index": 0, "arguments": rp.toolArgs})
			ev("response.output_item.done", map[string]any{"output_index": 0, "item": s.fnItem(rp, id, "completed", rp.toolArgs)})
		} else {
			ev("response.output_item.added", map[string]any{"output_index": 0, "item": s.msgItem(id, "in_progress", "")})
			part := func(t string) map[string]any {
				return map[string]any{"type": "output_text", "text": t, "annotations": []any{}}
			}
			ev("response.content_part.added", map[string]any{"item_id": "msg_" + id, "output_index": 0, "content_index": 0, "part": part("")})
			if !each(func(_ int, d string) {
				ev("response.output_text.delta", map[string]any{"item_id": "msg_" + id, "output_index": 0, "content_index": 0, "delta": d})
			}) {
				return
			}
			ev("response.output_text.done", map[string]any{"item_id": "msg_" + id, "output_index": 0, "content_index": 0, "text": rp.text})
			ev("response.content_part.done", map[string]any{"item_id": "msg_" + id, "output_index": 0, "content_index": 0, "part": part(rp.text)})
			ev("response.output_item.done", map[string]any{"output_index": 0, "item": s.msgItem(id, "completed", rp.text)})
		}
		ev("response.completed", map[string]any{"response": s.responsesObject(rq, rp, id, "completed")})
	case APIMessages:
		stop := "end_turn"
		k.data("message_start", map[string]any{"type": "message_start", "message": map[string]any{
			"id": "msg_" + id, "type": "message", "role": "assistant", "model": rq.Model, "content": []any{},
			"stop_reason": nil, "stop_sequence": nil, "usage": map[string]any{"input_tokens": u.in, "output_tokens": 1}}})
		if rp.kind == kindToolCall {
			stop = "tool_use"
			k.data("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{
				"type": "tool_use", "id": "toolu_" + id[:16], "name": rp.toolName, "input": map[string]any{}}})
			k.data("ping", map[string]any{"type": "ping"})
			if !each(func(_ int, d string) {
				k.data("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": d}})
			}) {
				return
			}
		} else {
			k.data("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
			k.data("ping", map[string]any{"type": "ping"})
			if !each(func(_ int, d string) {
				k.data("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": d}})
			}) {
				return
			}
		}
		k.data("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		k.data("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": map[string]any{"output_tokens": u.out}})
		k.data("message_stop", map[string]any{"type": "message_stop"})
	case APIOllama:
		line := func(content string, done bool) map[string]any {
			m := map[string]any{"model": rq.Model, "created_at": s.createdAt(), "message": map[string]any{"role": "assistant", "content": content}, "done": done}
			return m
		}
		if rp.kind == kindToolCall {
			m := line("", false)
			m["message"].(map[string]any)["tool_calls"] = []any{map[string]any{"function": map[string]any{"name": rp.toolName, "arguments": json.RawMessage(rp.toolArgs)}}}
			k.line(m)
		} else if !each(func(_ int, d string) { k.line(line(d, false)) }) {
			return
		}
		fin := line("", true)
		fin["done_reason"] = "stop"
		fin["total_duration"], fin["load_duration"] = 1000000, 100000
		fin["prompt_eval_count"], fin["prompt_eval_duration"] = u.in, 200000
		fin["eval_count"], fin["eval_duration"] = u.out, 700000
		k.line(fin)
	}
}

func chunk(s string, n int) []string {
	var out []string
	for len(s) > 0 {
		m := min(n, len(s))
		out = append(out, s[:m])
		s = s[m:]
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}
