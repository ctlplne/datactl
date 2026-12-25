package recognize_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/parse/recognize"
)

var _ parse.Recognizer = recognize.Tesseract{}

func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-tesseract")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRecognizeReadsStdinAndReturnsStdout(t *testing.T) {
	// The fake echoes its arguments and the byte count of stdin so that the
	// test proves what the program received.
	p := script(t, `n=$(wc -c | tr -d ' '); echo "args:$* bytes:$n secret:${DATACTL_TEST_SECRET:-none}"`)
	t.Setenv("DATACTL_TEST_SECRET", "must-not-leak")
	got, err := recognize.Tesseract{Path: p, Languages: "eng+deu"}.Recognize(context.Background(), "image/png", []byte("0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "args:stdin stdout -l eng+deu bytes:10 secret:none") {
		t.Errorf("got %q", got)
	}
}

func TestRecognizeBoundsTimeAndOutput(t *testing.T) {
	slow := script(t, `sleep 30`)
	start := time.Now()
	_, err := recognize.Tesseract{Path: slow, Timeout: 300 * time.Millisecond}.Recognize(context.Background(), "image/png", []byte("x"))
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 10*time.Second {
		t.Errorf("timeout: err=%v after %s", err, time.Since(start))
	}
	loud := script(t, `yes "ABCDEFGHIJKLMNOPQRSTUVWXYZ" | head -c 5000000`)
	_, err = recognize.Tesseract{Path: loud, MaxOutput: 1000}.Recognize(context.Background(), "image/png", []byte("x"))
	if !errors.Is(err, recognize.ErrOutputTooLarge) {
		t.Errorf("output bound: %v", err)
	}
}

func TestRecognizeErrorsCarryNoOutput(t *testing.T) {
	bad := script(t, `echo "sensitive-text-from-image" >&2; echo "sensitive-text-from-image"; exit 3`)
	_, err := recognize.Tesseract{Path: bad}.Recognize(context.Background(), "image/png", []byte("x"))
	if err == nil || strings.Contains(err.Error(), "sensitive") || !strings.Contains(err.Error(), "status 3") {
		t.Errorf("err %v", err)
	}
	if _, err := (recognize.Tesseract{Path: "/nonexistent/tesseract"}).Recognize(context.Background(), "image/png", []byte("x")); err == nil {
		t.Error("missing program accepted")
	}
	if _, err := (recognize.Tesseract{Path: bad}).Recognize(context.Background(), "application/pdf", []byte("x")); !errors.Is(err, recognize.ErrUnsupportedMedia) {
		t.Errorf("media: %v", err)
	}
	if _, err := (recognize.Tesseract{Path: bad, Languages: "-c x"}).Recognize(context.Background(), "image/png", []byte("x")); err == nil {
		t.Error("option injection through languages accepted")
	}
}

func TestWithParser(t *testing.T) {
	p := script(t, `cat >/dev/null; echo "Invoice 555-0100 text read from the picture"`)
	png := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x08\x00\x00\x00\x08\x08\x02\x00\x00\x00\x00\x00\x00\x00"), make([]byte, 20)...)
	var text string
	res, err := parse.ParseWith(context.Background(), "scan.png", strings.NewReader(string(png)), parse.DefaultLimits(),
		parse.Options{OCR: recognize.Tesseract{Path: p}}, func(s parse.Segment) error {
			if s.Kind == parse.KindOCR {
				text += s.Text
			}
			return nil
		})
	if err != nil || res.Status != parse.StatusComplete || !strings.Contains(text, "555-0100") {
		t.Errorf("status %s err %v text %q reasons %v", res.Status, err, text, res.Reasons)
	}
}
