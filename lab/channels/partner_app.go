// Package channels holds the lab's example application and the end-to-end
// tests of the application, web and mail channels. The application is what a
// customer would write: it asks the gateway before it sends a file to a
// partner, and sends exactly what the answer allows.
package channels

import (
	"bytes"
	"context"
	"fmt"
	"net/http"

	datactl "github.com/ctlplne/datactl/sdk/go"
)

// PartnerApp exports files to a partner endpoint through the decision API.
type PartnerApp struct {
	Gateway *datactl.Client
	// Partner is the address of the partner's receiver; Destination is its
	// registered destination at the gateway.
	Partner     string
	Destination string
	HTTP        *http.Client
}

// Export sends data to the partner if the policy allows it. It returns the
// decision, which carries the reason when the answer is no.
func (a *PartnerApp) Export(ctx context.Context, name string, data []byte) (*datactl.Decision, error) {
	cl := a.HTTP
	if cl == nil {
		cl = http.DefaultClient
	}
	return a.Gateway.Transfer(ctx, datactl.Request{
		Action:      "file.transfer",
		Destination: datactl.Destination{ID: a.Destination},
		Purpose:     "partner_exchange",
	}, data, func(ctx context.Context, b []byte) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, a.Partner+"/exports/"+name, bytes.NewReader(b))
		if err != nil {
			return 0, err
		}
		resp, err := cl.Do(req)
		if err != nil {
			return 0, fmt.Errorf("send to partner: %w", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	})
}
