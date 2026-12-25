//go:build unix

package sandbox

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/ctlplne/datactl/internal/parse"
)

func TestFrameRoundTripAndBound(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, frameSegment, []byte(`{"t":"x"}`)); err != nil {
		t.Fatal(err)
	}
	typ, payload, err := readFrame(&buf, 100)
	if err != nil || typ != frameSegment || string(payload) != `{"t":"x"}` {
		t.Fatalf("round trip: %c %q %v", typ, payload, err)
	}
	huge := []byte{frameSegment, 0xFF, 0xFF, 0xFF, 0xFF}
	if _, _, err := readFrame(bytes.NewReader(huge), 1<<20); err == nil {
		t.Fatal("a 4 GiB frame header was accepted")
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{'S', 0, 0, 0, 2, '{', '}'})
	f.Add([]byte{'R', 0, 0, 0, 0})
	f.Add([]byte{'S', 0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for i := 0; i < 8; i++ {
			typ, payload, err := readFrame(r, 1<<16)
			if err != nil {
				return
			}
			if len(payload) > 1<<16 {
				t.Fatal("payload over the bound")
			}
			if typ == frameSegment {
				var ws wireSegment
				_ = json.Unmarshal(payload, &ws)
				_ = ws.segment()
			}
			if typ == frameResult {
				var res parse.Result
				_ = json.Unmarshal(payload, &res)
			}
		}
	})
}
