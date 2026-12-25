package packaging

import (
	"encoding/base64"

	"github.com/ctlplne/datactl/internal/evalpg"
)

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func pinned(t Target) (evalpg.Pinned, bool) { return evalpg.PinnedFor(t.OS, t.Arch) }
