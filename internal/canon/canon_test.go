package canon

import (
	"encoding/json"
	"math"
	"testing"
	"testing/quick"
)

// Values from RFC 8785 section 3.2.2 and appendix B.
func TestRFC8785Examples(t *testing.T) {
	in := `{
	  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
	  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
	  "literals": [null, true, false]
	}`
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`
	got, err := Normalize([]byte(in))
	if err != nil || string(got) != want {
		t.Fatalf("got  %s\nwant %s\nerr %v", got, want, err)
	}
	bits := map[uint64]string{
		0x0000000000000001: "5e-324", 0x7fefffffffffffff: "1.7976931348623157e+308",
		0x4340000000000000: "9007199254740992", 0x44b52d02c7e14af6: "1e+23",
		0x41b3de4355555553: "333333333.3333332", 0x41b3de4355555554: "333333333.33333325",
		0x3eb0c6f7a0b5ed8d: "0.000001", 0x3eb0c6f7a0b5ed8c: "9.999999999999997e-7",
	}
	for b, want := range bits {
		if got := formatES6(math.Float64frombits(b)); got != want {
			t.Errorf("%x: got %s want %s", b, got, want)
		}
	}
}

func TestMemberOrderUsesUTF16(t *testing.T) {
	got, err := Normalize([]byte(`{"\u20ac":1,"\r":2,"\ufb33":3,"1":4,"\ud83d\ude00":5,"\u0080":6,"\u00f6":7}`))
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"\\r\":2,\"1\":4,\"\u0080\":6,\"ö\":7,\"€\":1,\"😀\":5,\"\ufb33\":3}"
	if string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestDuplicateAndTrailingDataAreRefused(t *testing.T) {
	for _, s := range []string{`{"a":1,"a":2}`, `{} {}`, `[1`, ``} {
		if _, err := Normalize([]byte(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestNormalizeIsIdempotentAndLossless(t *testing.T) {
	f := func(m map[string]float64, s []string) bool {
		first, err := Marshal(map[string]any{"m": m, "s": s})
		if err != nil {
			return false
		}
		second, err := Normalize(first)
		if err != nil || string(first) != string(second) {
			return false
		}
		var back struct {
			M map[string]float64
			S []string
		}
		if err := json.Unmarshal(first, &back); err != nil || len(back.M) != len(m) {
			return false
		}
		for k, v := range m {
			if back.M[k] != v {
				return false
			}
		}
		return true
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}
