package mysql

import (
	"math/big"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProbesStayInsideTheKeyRange(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	cases := []struct {
		name         string
		kc           keyCol
		min, max     string
		check        func(v any) bool
		wantDistinct int
	}{
		{"int", keyCol{dataType: "int"}, "10", "5000", func(v any) bool { n, _ := strconv.Atoi(v.(string)); return n >= 10 && n <= 5000 }, 50},
		{"negative bigint", keyCol{dataType: "bigint"}, "-9223372036854775808", "9223372036854775807", func(v any) bool { _, ok := new(big.Int).SetString(v.(string), 10); return ok }, 50},
		{"unsigned bigint", keyCol{dataType: "bigint", colType: "bigint unsigned"}, "0", "18446744073709551615", func(v any) bool { _, ok := new(big.Int).SetString(v.(string), 10); return ok }, 50},
		{"decimal", keyCol{dataType: "decimal", colType: "decimal(10,2)"}, "-5.50", "120.25", func(v any) bool {
			s := v.(string)
			f, err := strconv.ParseFloat(s, 64)
			return err == nil && f >= -5.5 && f <= 120.25 && len(s[strings.IndexByte(s, '.')+1:]) == 2
		}, 50},
		{"date", keyCol{dataType: "date"}, "2020-01-01", "2024-12-31", func(v any) bool {
			d, err := time.Parse("2006-01-02", v.(string))
			return err == nil && !d.Before(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) && !d.After(time.Date(2024, 12, 31, 0, 0, 0, 0, time.UTC))
		}, 50},
		{"datetime with zero date as minimum", keyCol{dataType: "datetime"}, "0000-00-00 00:00:00", "2024-06-30 12:30:45", func(v any) bool {
			_, err := time.Parse("2006-01-02 15:04:05", v.(string))
			return err == nil
		}, 50},
		{"time beyond 24 hours", keyCol{dataType: "time"}, "-10:00:00", "838:59:59", func(v any) bool { return strings.Count(v.(string), ":") == 2 }, 50},
		{"hex strings", keyCol{dataType: "char", colType: "char(32)"}, "000a1", "ffee9", func(v any) bool {
			s := v.(string)
			return s >= "0" && s[0] >= '0' && s[0] <= 'f'
		}, 15},
		{"binary", keyCol{dataType: "varbinary", binary: true}, "\x00\x01", "\xfe\xff", func(v any) bool { _, ok := v.([]byte); return ok }, 50},
	}
	for _, c := range cases {
		p, ok := newProber(c.kc, c.min, c.max)
		if !ok {
			t.Errorf("%s: no prober", c.name)
			continue
		}
		seen := map[string]bool{}
		for i := 0; i < 300; i++ {
			v, ok := p.next(r)
			if !ok || !c.check(v) {
				t.Fatalf("%s: probe %v is outside the range or malformed", c.name, v)
			}
			seen[keyString([]keyValue{{s: toS(v)}})] = true
		}
		if len(seen) < c.wantDistinct {
			t.Errorf("%s: only %d distinct probes in 300", c.name, len(seen))
		}
	}
}

func toS(v any) string {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return v.(string)
}

func TestProbersRefuseWhatTheyCannotProbe(t *testing.T) {
	if _, ok := newProber(keyCol{dataType: "varchar"}, "ärger", "zebra"); ok {
		t.Error("a key whose lowest value starts with a non-ASCII character cannot be probed as text")
	}
	if _, ok := newProber(keyCol{dataType: "int"}, "abc", "5"); ok {
		t.Error("non-numeric bounds")
	}
	if _, ok := newProber(keyCol{dataType: "int"}, "9", "3"); ok {
		t.Error("an inverted range")
	}
	if _, ok := newProber(keyCol{dataType: "double"}, "1", "2"); ok {
		t.Error("floating point keys do not round-trip")
	}
	p, ok := newProber(keyCol{dataType: "varchar"}, "same", "same")
	if !ok {
		t.Fatal("a single value")
	}
	if v, _ := p.next(rand.New(rand.NewSource(1))); v != "same" {
		t.Errorf("single value probe %v", v)
	}
	for _, dt := range []string{"float", "double", "bit", "json", "blob", "text", "geometry", "enum", "set"} {
		if usableKeyType(dt) {
			t.Errorf("%s must not be a paging key", dt)
		}
	}
	for _, dt := range []string{"int", "bigint", "decimal", "date", "datetime", "timestamp", "char", "varchar", "binary", "varbinary", "year", "time"} {
		if !usableKeyType(dt) {
			t.Errorf("%s should be a paging key", dt)
		}
	}
}

func TestDecimalHelpers(t *testing.T) {
	v, ok := scaledDecimal("-12.30", 2)
	if !ok || v.String() != "-1230" || formatScaled(v, 2) != "-12.30" {
		t.Errorf("scaled %v %v", v, ok)
	}
	if formatScaled(big.NewInt(5), 3) != "0.005" || formatScaled(big.NewInt(-5), 3) != "-0.005" || formatScaled(big.NewInt(7), 0) != "7" {
		t.Error("formatting small values")
	}
	if _, ok := scaledDecimal("1.234", 2); ok {
		t.Error("more digits than the scale")
	}
	if decimalScale("decimal(10,4)") != 4 || decimalScale("decimal(10)") != 0 || decimalScale("int") != 0 {
		t.Error("scale parse")
	}
	if s, ok := parseTimeValue("-838:59:59"); !ok || formatTimeValue(s) != "-838:59:59" {
		t.Error("time round trip")
	}
}

func TestKeysetConditionsAndTokens(t *testing.T) {
	r := &reader{t: &tableMeta{schema: "app", name: "t", keyName: "PRIMARY",
		key: []keyCol{{name: "tenant", dataType: "int"}, {name: "id", dataType: "bigint"}, {name: "tag", dataType: "varbinary", binary: true}}}}
	cond, args := r.after([]keyValue{{s: "7"}, {s: "42"}, {s: "\x00\xff", bin: true}})
	want := "(`tenant` > ?) OR (`tenant` = ? AND `id` > ?) OR (`tenant` = ? AND `id` = ? AND `tag` > ?)"
	if cond != want {
		t.Errorf("condition %q", cond)
	}
	if len(args) != 6 || args[0] != "7" || args[5].([]byte)[1] != 0xff {
		t.Errorf("args %v", args)
	}
	tok := r.token([]keyValue{{s: "7"}, {s: "42"}, {s: "\x00\xff", bin: true}})
	back, err := r.parseToken(tok)
	if err != nil || len(back) != 3 || back[2].s != "\x00\xff" || !back[2].bin || back[0].s != "7" {
		t.Fatalf("round trip %v %v", back, err)
	}
	other := &reader{t: &tableMeta{schema: "app", name: "other", key: r.t.key}}
	if _, err := other.parseToken(tok); err == nil {
		t.Error("a token of another table was accepted")
	}
	changed := &reader{t: &tableMeta{schema: "app", name: "t", key: r.t.key[:2]}}
	if _, err := changed.parseToken(tok); err == nil {
		t.Error("a token of a key that has changed was accepted")
	}
	for _, bad := range []string{"", "x", "k1:!!!", "k1:" + "e30"} {
		if _, err := r.parseToken(bad); err == nil {
			t.Errorf("token %q accepted", bad)
		}
	}
	if strings.Contains(tok, "tenant") && false {
		t.Error("unreachable")
	}
}

func TestPickWeighted(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	items := []int64{1, 1, 98}
	counts := make([]int, 3)
	for i := 0; i < 2000; i++ {
		counts[pickWeighted(r, items, func(v int64) int64 { return v }, 100)]++
	}
	if counts[2] < 1800 || counts[0] == 0 && counts[1] == 0 {
		t.Errorf("weights not honoured: %v", counts)
	}
	if pickWeighted(r, items[:1], func(v int64) int64 { return v }, 1) != 0 {
		t.Error("single item")
	}
	_ = slices.Max(counts)
}
