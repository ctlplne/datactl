package load

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
)

// The model receives two submissions. The second answer returns first.
// The chain digest and decision digest are intentionally different from
// the two receivers' digests.
func joinedExchanges(at time.Time) ([]Sent, []gatewayctl.Record) {
	sent := make([]Sent, 2)
	rows := make([]gatewayctl.Record, 4)
	for i := range sent {
		key, body := prompt("a1", i)
		answer := []byte(`{"id":"cmpl-` + key + `","choices":[{"message":{"role":"assistant","content":"The plan is on schedule."}}]}`)
		sent[i] = Sent{Key: key, Status: http.StatusOK, Arrived: 1, Digest: crypto.Digest(body), AppDigest: crypto.Digest(answer), AppBytes: int64(len(answer)), Decision: ids.Format("dcn", ids.New())}
		op := ids.Format("req", ids.New())
		for _, n := range []int{i, 3 - i} {
			action, rid, did, data := decision.ActionModelSubmit, op, ids.Format("dcn", ids.New()), body
			if n != i {
				action, rid, did, data = decision.ActionModelResponse, ids.Format("req", ids.New()), sent[i].Decision, answer
			}
			rows[n] = gatewayctl.Record{
				Seq: int64(n + 1), At: at.Add(time.Duration(n) * time.Millisecond),
				Digest:   crypto.Digest([]byte(fmt.Sprintf("chain-%d", n))),
				Request:  decision.Request{ID: rid, Schema: decision.Schema, Operation: op, Action: action, Channel: decision.ChannelGatewayModel, Subject: decision.Subject{ID: "load-application"}, Content: &decision.Content{Digest: crypto.Digest(data), Bytes: int64(len(data))}},
				Decision: decision.Decision{Schema: decision.Schema, ID: did, RequestID: rid, RequestDigest: crypto.Digest([]byte("decision-" + rid)), Mode: decision.ModeEnforce, Outcome: decision.Allow},
				Release:  gatewayctl.Release{Status: "forwarded", Digest: crypto.Digest(data), Bytes: int64(len(data)), Upstream: http.StatusOK},
			}
		}
	}
	return sent, rows
}

func addJoined(index *recordIndex, r gatewayctl.Record) {
	index.add(recordedRelease{action: string(r.Request.Action), request: r.Request.ID,
		operation: r.Request.Operation, decision: r.Decision.ID, decidedRequest: r.Decision.RequestID,
		scope: r.Request.Subject.ID, digest: r.Release.Digest, bytes: r.Release.Bytes, sequence: r.Seq,
		forwarded: r.Release.Status == "forwarded" && r.Release.Upstream == http.StatusOK})
}

func TestLoadJoinedReceipts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]Sent, []gatewayctl.Record)
		valid  bool
	}{
		{"out of order", func([]Sent, []gatewayctl.Record) {}, true},
		{"crossed", func(_ []Sent, r []gatewayctl.Record) {
			r[2].Request.Operation, r[3].Request.Operation = r[3].Request.Operation, r[2].Request.Operation
		}, false},
		{"reused operation", func(_ []Sent, r []gatewayctl.Record) {
			r[1].Request.Operation = r[0].Request.Operation
			r[1].Request.ID = r[0].Request.ID
			r[1].Decision.RequestID = r[0].Request.ID
			r[2].Request.Operation = r[0].Request.ID
		}, false},
		{"missing link", func(_ []Sent, r []gatewayctl.Record) { r[3].Request.Operation = "" }, false},
		{"altered submission", func(_ []Sent, r []gatewayctl.Record) { r[0].Request.Operation = r[1].Request.ID }, false},
		{"wrong decision owner", func(_ []Sent, r []gatewayctl.Record) { r[3].Decision.RequestID = r[0].Request.ID }, false},
		{"same decision", func(_ []Sent, r []gatewayctl.Record) { r[0].Decision.ID = r[3].Decision.ID }, false},
		{"repeated answer request", func(_ []Sent, r []gatewayctl.Record) {
			r[2].Request.ID = r[3].Request.ID
			r[2].Decision.RequestID = r[3].Request.ID
		}, false},
		{"reverse chain", func(_ []Sent, r []gatewayctl.Record) { r[3].Seq, r[0].Seq = r[0].Seq, r[3].Seq }, false},
		{"different subject", func(_ []Sent, r []gatewayctl.Record) { r[3].Request.Subject.ID = "other-application" }, false},
		{"unobserved answer", func(s []Sent, _ []gatewayctl.Record) { s[0].Status = http.StatusNoContent }, false},
		{"delivery error", func(s []Sent, _ []gatewayctl.Record) { s[1].Error = "invalid reply" }, false},
		{"empty receipt", func(s []Sent, _ []gatewayctl.Record) { s[1].AppDigest = "" }, false},
		{"wrong byte count", func(_ []Sent, r []gatewayctl.Record) { r[3].Release.Bytes++ }, false},
		{"wrong submit length", func(_ []Sent, r []gatewayctl.Record) { r[0].Release.Bytes-- }, false},
		{"wrong upstream", func(_ []Sent, r []gatewayctl.Record) { r[3].Release.Upstream = http.StatusNoContent }, false},
		{"interrupted", func(_ []Sent, r []gatewayctl.Record) { r[3].Release.Status = "interrupted" }, false},
		{"wrong digest case", func(_ []Sent, r []gatewayctl.Record) { r[3].Release.Digest = strings.ToUpper(r[3].Release.Digest) }, false},
		{"wrong digest owner", func(_ []Sent, r []gatewayctl.Record) { r[3].Release.Digest = r[3].Digest }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, rows := joinedExchanges(time.Now().UTC())
			tc.change(sent, rows)
			index := newRecordIndex()
			// Database order is not part of the contract.
			for _, i := range []int{3, 0, 2, 1} {
				addJoined(index, rows[i])
			}
			missing, duplicates := index.compare(sent)
			if (missing == 0 && duplicates == 0) != tc.valid {
				t.Errorf("joined evidence had %d missing or inconsistent pairs, %d duplicates", missing, duplicates)
			}
		})
	}
}

func TestLoadJoinedReceiptsKeepApplicationByteCount(t *testing.T) {
	key, promptBytes := prompt("a1", 5)
	answer := `{"id":"cmpl-` + key + `","choices":[{"message":{"role":"assistant","content":"The plan is on schedule."}}]}` + "\n"
	h := inProcessModel{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Datactl-Decision", "response")
		_, _ = io.WriteString(w, answer)
	})}
	x := Sent{Key: key}
	if err := send(t.Context(), &http.Client{Transport: h}, "http://model.example", "", promptBytes, &x); err != nil {
		t.Fatal("the application did not receive an answer")
	}
	if x.AppBytes != int64(len(answer)) || x.AppDigest != crypto.Digest([]byte(answer)) {
		t.Error("the application receipt omitted framing bytes")
	}
}
