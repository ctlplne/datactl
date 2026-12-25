package snowflake

import (
	"slices"
	"testing"
)

func TestNamesSurviveQuotingAndPaths(t *testing.T) {
	for _, n := range [][]string{{"a", "b"}, {`a"";drop`, "x.y"}, {" ", `"`}, {"a/b", "100%"}} {
		got, err := splitName(qualified(n...))
		if err != nil || !slices.Equal(got, n) {
			t.Errorf("%q: %q %v", n, got, err)
		}
		if !slices.Equal(pathNames(objectPath(n...)), n) {
			t.Errorf("%q: path %q", n, pathNames(objectPath(n...)))
		}
	}
}

func FuzzProviderAnswers(f *testing.F) {
	f.Add(200, []byte(`{"code":"090001","resultSetMetaData":{"numRows":1,"rowType":[{"name":"A"}],"partitionInfo":[{}]},"data":[["x"]]}`), `"a"."b""c"`, "sf1:eyJkIjoxfQ")
	f.Add(422, []byte(`{"code":"002003","sqlState":"42S02","message":"x"}`), `"unterminated`, "sf1:")
	f.Fuzz(func(t *testing.T, status int, body []byte, name, cur string) {
		if r, err := decode(status, body); err == nil && r.ResultSetMetaData != nil {
			s := &session{set: &settings{}}
			_, _ = s.rows(t.Context(), statement{}, &response{ResultSetMetaData: &meta{RowType: r.ResultSetMetaData.RowType}, Data: r.Data}, func(x row) error { _ = x.num("a"); return nil })
		} else if err != nil {
			_ = err.Error()
		}
		if parts, err := splitName(name); err == nil {
			if again, err := splitName(qualified(parts...)); err != nil || !slices.Equal(again, parts) {
				t.Errorf("%q: %q then %q", name, parts, again)
			}
		}
		_, _ = parseCursor(cur)
		if r, err := parseRef(cur + name); err == nil {
			_ = r.revoke() + r.grant(true)
		}
		_, _ = parseRef(string(body))
	})
}
