package mcp_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/mcp"
)

func TestParseKindsAndIDs(t *testing.T) {
	cases := []struct {
		in     string
		kind   mcp.Kind
		id     string
		method string
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"ping"}`, mcp.KindRequest, "1", "ping"},
		{`{"jsonrpc":"2.0","id":"abc","method":"ping","params":{}}`, mcp.KindRequest, `"abc"`, "ping"},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, mcp.KindNotification, "", "notifications/initialized"},
		{`{"jsonrpc":"2.0","id":9007199254740993,"result":{}}`, mcp.KindResponse, "9007199254740993", ""},
		{`{"jsonrpc":"2.0","id":"1","error":{"code":-32601,"message":"x"}}`, mcp.KindError, `"1"`, ""},
		{`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}`, mcp.KindError, "null", ""},
	}
	for _, c := range cases {
		m, err := mcp.Parse([]byte(c.in), mcp.Limits{})
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if m.Kind != c.kind || m.ID.String() != c.id || m.Method != c.method {
			t.Errorf("%s: got kind=%v id=%q method=%q", c.in, m.Kind, m.ID, m.Method)
		}
		if !bytes.Equal(m.Bytes(), []byte(c.in)) {
			t.Errorf("bytes not preserved")
		}
	}
}

func TestUnknownFieldsSurviveByteForByte(t *testing.T) {
	in := `{ "jsonrpc":"2.0", "x-ext":{"a":[1,2.50,"é"]}, "id":7,"method":"tools/call","params":{"name":"t","_meta":{"vendor/k":1e3},"extra":  true}}`
	m, err := mcp.Parse([]byte(in), mcp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if string(m.Bytes()) != in {
		t.Fatal("original bytes changed")
	}
	// Replacing params keeps every other member's bytes and order.
	n, err := m.With("params", json.RawMessage(`{"name":"u"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := n.Field("x-ext"); string(got) != `{"a":[1,2.50,"é"]}` {
		t.Fatalf("extension changed: %s", got)
	}
	if strings.Join(n.Keys(), ",") != "jsonrpc,x-ext,id,method,params" {
		t.Fatalf("order changed: %v", n.Keys())
	}
	if n.ID.String() != "7" {
		t.Fatal("id changed")
	}
}

func TestMalformedCorpus(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 200) + "1" + strings.Repeat("}", 200)
	cases := map[string]struct {
		in  string
		err error
	}{
		"empty":             {``, mcp.ErrInvalidMessage},
		"not object":        {`"x"`, mcp.ErrInvalidMessage},
		"number":            {`1`, mcp.ErrInvalidMessage},
		"truncated":         {`{"jsonrpc":"2.0","id":1,"method":"ping"`, mcp.ErrInvalidMessage},
		"trailing garbage":  {`{"jsonrpc":"2.0","id":1,"method":"ping"} x`, mcp.ErrInvalidMessage},
		"two objects":       {`{"jsonrpc":"2.0","method":"a"}{"jsonrpc":"2.0","method":"b"}`, mcp.ErrInvalidMessage},
		"no version":        {`{"id":1,"method":"ping"}`, mcp.ErrInvalidMessage},
		"wrong version":     {`{"jsonrpc":"1.0","id":1,"method":"ping"}`, mcp.ErrInvalidMessage},
		"null id request":   {`{"jsonrpc":"2.0","id":null,"method":"ping"}`, mcp.ErrInvalidMessage},
		"bool id":           {`{"jsonrpc":"2.0","id":true,"method":"ping"}`, mcp.ErrInvalidMessage},
		"object id":         {`{"jsonrpc":"2.0","id":{},"method":"ping"}`, mcp.ErrInvalidMessage},
		"fraction id":       {`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, mcp.ErrInvalidMessage},
		"empty method":      {`{"jsonrpc":"2.0","id":1,"method":""}`, mcp.ErrInvalidMessage},
		"method number":     {`{"jsonrpc":"2.0","id":1,"method":5}`, mcp.ErrInvalidMessage},
		"params scalar":     {`{"jsonrpc":"2.0","id":1,"method":"m","params":3}`, mcp.ErrInvalidMessage},
		"result and error":  {`{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}}`, mcp.ErrInvalidMessage},
		"neither":           {`{"jsonrpc":"2.0","id":1}`, mcp.ErrInvalidMessage},
		"response no id":    {`{"jsonrpc":"2.0","result":{}}`, mcp.ErrInvalidMessage},
		"method and result": {`{"jsonrpc":"2.0","id":1,"method":"m","result":{}}`, mcp.ErrInvalidMessage},
		"bad error object":  {`{"jsonrpc":"2.0","id":1,"error":"nope"}`, mcp.ErrInvalidMessage},
		"dup top key":       {`{"jsonrpc":"2.0","id":1,"id":2,"method":"m"}`, mcp.ErrDuplicateKey},
		"dup nested key":    {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}`, mcp.ErrDuplicateKey},
		"dup in array obj":  {`{"jsonrpc":"2.0","id":1,"method":"m","params":{"l":[{"k":1,"k":2}]}}`, mcp.ErrDuplicateKey},
		"too deep":          {deep, mcp.ErrTooDeep},
		"invalid utf8":      {"{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"params\":{\"a\":\"\xff\"}}", mcp.ErrNotUTF8},
		"bom":               {"\xef\xbb\xbf{\"jsonrpc\":\"2.0\",\"method\":\"m\"}", mcp.ErrInvalidMessage},
		"array":             {`[1]`, mcp.ErrInvalidMessage},
	}
	for name, c := range cases {
		_, err := mcp.Parse([]byte(c.in), mcp.Limits{})
		if !errors.Is(err, c.err) {
			t.Errorf("%s: got %v, want %v", name, err, c.err)
		}
	}
	big := `{"jsonrpc":"2.0","method":"m","params":{"a":"` + strings.Repeat("x", 1000) + `"}}`
	if _, err := mcp.Parse([]byte(big), mcp.Limits{MaxMessageBytes: 500}); !errors.Is(err, mcp.ErrTooLarge) {
		t.Errorf("size limit: %v", err)
	}
	if _, err := mcp.Parse([]byte(`{"jsonrpc":"2.0","method":"m","params":{"a":{"b":{"c":1}}}}`), mcp.Limits{MaxDepth: 3}); !errors.Is(err, mcp.ErrTooDeep) {
		t.Errorf("depth limit: %v", err)
	}
}

func TestBatchByRevision(t *testing.T) {
	b := `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`
	for _, rev := range allRevs {
		msgs, batch, err := mcp.ParseBatch([]byte(b), rev, mcp.Limits{})
		if rev.AllowsBatch() {
			if err != nil || !batch || len(msgs) != 2 {
				t.Errorf("%s: %v %v %d", rev, err, batch, len(msgs))
			}
		} else if !errors.Is(err, mcp.ErrBatchNotAllowed) {
			t.Errorf("%s: batch must be refused, got %v", rev, err)
		}
	}
	if _, _, err := mcp.ParseBatch([]byte(`[]`), mcp.Rev20250326, mcp.Limits{}); !errors.Is(err, mcp.ErrEmptyBatch) {
		t.Errorf("empty batch: %v", err)
	}
	big := "[" + strings.Repeat(`{"jsonrpc":"2.0","method":"m"},`, 40) + `{"jsonrpc":"2.0","method":"m"}]`
	if _, _, err := mcp.ParseBatch([]byte(big), mcp.Rev20250326, mcp.Limits{MaxBatch: 32}); !errors.Is(err, mcp.ErrBatchTooLarge) {
		t.Errorf("batch size: %v", err)
	}
	if _, _, err := mcp.ParseBatch([]byte(`[{"jsonrpc":"2.0","id":1,"method":"a"},5]`), mcp.Rev20250326, mcp.Limits{}); err == nil {
		t.Error("bad batch member accepted")
	}
}

func TestContentRoundTripsUnknownTypes(t *testing.T) {
	in := `{"content":[{"type":"text","text":"a"},{"type":"image","data":"AAA=","mimeType":"image/png"},{"type":"audio","data":"AAA=","mimeType":"audio/wav"},{"type":"resource_link","uri":"file:///x","name":"x"},{"type":"resource","resource":{"uri":"u","text":"t"}},{"type":"hologram","depth":3,"vendor":{"k":1}}],"structuredContent":[1,2],"isError":false}`
	r, err := mcp.Unmarshal[mcp.CallToolResult](json.RawMessage(in))
	if err != nil || len(r.Content) != 6 {
		t.Fatalf("%v %d", err, len(r.Content))
	}
	if r.Content[2].MIMEType != "audio/wav" || r.Content[4].Resource == nil || r.Content[3].URI != "file:///x" {
		t.Fatalf("typed fields: %+v", r.Content)
	}
	out, _ := json.Marshal(r.Content[5])
	if string(out) != `{"type":"hologram","depth":3,"vendor":{"k":1}}` {
		t.Fatalf("unknown content type corrupted: %s", out)
	}
	if string(r.StructuredContent) != `[1,2]` {
		t.Fatalf("structuredContent must allow any JSON: %s", r.StructuredContent)
	}
}

func FuzzParse(f *testing.F) {
	seeds := []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"a","result":{"x":[1,2,{"y":null}]}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"m","data":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":0.5}}`,
		`[{"jsonrpc":"2.0","id":1,"method":"a"}]`,
		`{"jsonrpc":"2.0","id":1,"id":2}`,
		`{`, `}`, ``, `null`, "\xff",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := mcp.Limits{MaxMessageBytes: 1 << 16, MaxDepth: 16, MaxBatch: 8}
		m, err := mcp.Parse(data, lim)
		if err == nil {
			// invariants: re-parsing the preserved bytes gives the same message
			m2, err2 := mcp.Parse(m.Bytes(), lim)
			if err2 != nil || m2.Kind != m.Kind || m2.ID != m.ID || m2.Method != m.Method {
				t.Fatalf("round trip differs: %v", err2)
			}
			if m.Kind == mcp.KindInvalid {
				t.Fatal("valid parse with invalid kind")
			}
			if n, err := m.With("x-fuzz", json.RawMessage(`1`)); err != nil || n.Kind != m.Kind {
				t.Fatalf("With broke message: %v", err)
			}
		}
		_, _, _ = mcp.ParseBatch(data, mcp.Rev20250326, lim)
	})
}

func TestReplyHelpers(t *testing.T) {
	req := raw(t, `{"jsonrpc":"2.0","id":"q-1","method":"tools/call","params":{"name":"t"}}`)
	r, err := req.ReplyError(mcp.CodePolicyRefused, "blocked by policy", map[string]string{"rule": "r1"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Kind != mcp.KindError || r.ID.String() != `"q-1"` || r.Error.Code != mcp.CodePolicyRefused {
		t.Fatalf("%s", r.Bytes())
	}
	if _, err := raw(t, `{"jsonrpc":"2.0","method":"x"}`).Reply(nil); err == nil {
		t.Fatal("cannot reply to a notification")
	}
}

func TestSchemaForAndValidate(t *testing.T) {
	type in struct {
		Name  string   `json:"name" jsonschema:"who"`
		Age   int      `json:"age,omitempty"`
		Tags  []string `json:"tags,omitempty"`
		Inner *struct {
			X float64 `json:"x"`
		} `json:"inner,omitempty"`
	}
	sc, err := mcp.SchemaFor[in]()
	if err != nil {
		t.Fatal(err)
	}
	ok := func(j string) error { return mcp.ValidateSchema(sc, json.RawMessage(j)) }
	if err := ok(`{"name":"a","age":3,"tags":["x"],"inner":{"x":1.5}}`); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{}`, `{"name":1}`, `{"name":"a","extra":1}`, `{"name":"a","age":1.5}`, `{"name":"a","tags":[1]}`, `{"name":"a","inner":{}}`, `[]`} {
		err := ok(bad)
		if !errors.Is(err, mcp.ErrSchema) {
			t.Errorf("%s accepted (%v)", bad, err)
		}
	}
	if err := ok(`{"name":"secret-value","extra":"secret-value"}`); err != nil && strings.Contains(err.Error(), "secret-value") {
		t.Fatal("validation error leaks a value")
	}
}
