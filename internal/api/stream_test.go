package api_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
)

// files is an extension with a download that can go wrong.
type files struct{ after int }

func (f *files) Register(a *api.API) {
	api.Register(a, api.Op{ID: "get-test-file", Method: http.MethodGet, Path: "/api/v1/test/file", Tag: "Test", Public: true, Summary: "Test"},
		func(context.Context, *authn.Principal, *struct{}) (*huma.StreamResponse, error) {
			return a.Stream("get-test-file", map[string]string{"Content-Type": "text/plain"}, func(_ context.Context, w io.Writer) error {
				for i := range 300 {
					if i == f.after {
						return fmt.Errorf("%w: nothing there", authn.ErrForbidden)
					}
					if _, err := w.Write(bytes.Repeat([]byte("x"), 1024)); err != nil {
						return err
					}
				}
				return nil
			}), nil
		})
}

// TestABrokenDownloadNeverLooksComplete makes a download fail before its first
// byte, in the middle, and not at all.
func TestABrokenDownloadNeverLooksComplete(t *testing.T) {
	f := &files{}
	e := apitest.New(t, func(*apitest.Env) []api.Extension { return []api.Extension{f} })
	get := func() (int, []byte, error) {
		resp, err := http.Get(e.Server.URL + "/api/v1/test/file")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, b, err
	}
	f.after = 0
	if status, b, err := get(); status != http.StatusForbidden || err != nil || !strings.Contains(string(b), `"code":"forbidden"`) {
		t.Errorf("a failure before the first byte: %d %v %.200s", status, err, b)
	}
	f.after = 200
	if status, b, err := get(); status != http.StatusOK || !errors.Is(err, io.ErrUnexpectedEOF) || len(b) >= 300<<10 {
		t.Errorf("a failure in the middle: status %d, %d bytes, %v", status, len(b), err)
	}
	f.after = -1
	if status, b, err := get(); status != http.StatusOK || err != nil || len(b) != 300<<10 {
		t.Errorf("no failure: status %d, %d bytes, %v", status, len(b), err)
	}
}
