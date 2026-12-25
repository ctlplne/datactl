package bigquery

import (
	"encoding/json"
	"testing"
)

func FuzzProviderAnswers(f *testing.F) {
	f.Add([]byte(`{"bindings":[{"role":"r","members":["user:a"]}],"etag":"x"}`), []byte(`[{"v":"1"}]`), "bq1:eyJkIjoiYSJ9")
	f.Add([]byte(`{"error":{"errors":[{"reason":"accessDenied"}]}}`), []byte(`{"f":[{"v":null}]}`), "bq1:")
	f.Fuzz(func(t *testing.T, a, b []byte, s string) {
		var p policy
		if json.Unmarshal(a, &p) == nil {
			if out, err := json.Marshal(p); err != nil || !json.Valid(out) {
				t.Errorf("a policy that was read cannot be written: %v", err)
			}
		}
		_ = parseError(403, a).Error()
		var e entry
		if json.Unmarshal(a, &e) == nil {
			_ = e.member()
		}
		for _, fd := range []field{{Type: "STRING"}, {Type: "TIMESTAMP"}, {Type: "JSON"}, {Type: "RECORD", Fields: []field{{Type: "STRING", Mode: "REPEATED"}}}, {Type: "STRING", Mode: "REPEATED"}} {
			_, _ = text(fd, b)
		}
		_, _ = parseCursor(s)
		_, _ = parseRef(s)
		_ = canonical(a)
		_ = pathNames(s)
	})
}
