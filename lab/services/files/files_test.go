package files_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/receiver"
)

// The drop is the receiver handler with quota and fail-after; the behaviour is
// proven in the receiver tests. This checks the PUT path with the files status.
func TestPutIsStored(t *testing.T) {
	store, _ := capture.Open(t.TempDir())
	defer store.Close()
	addr := capture.StartHTTP(t, capture.Middleware(store, capture.Options{Listener: "drop"}, receiver.Handler(store, receiver.Options{Status: 201})))
	req, _ := http.NewRequest(http.MethodPut, "http://"+addr+"/partner/a.csv", bytes.NewReader([]byte("a,b\n1,2\n")))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || store.Entries()[0].Method != http.MethodPut || store.Entries()[0].Bytes != 8 {
		t.Fatalf("%d %+v", resp.StatusCode, store.Entries())
	}
}
