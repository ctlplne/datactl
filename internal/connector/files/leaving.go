package files

import (
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Leaving lists how to take back the read right on the paths.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	var linux []string
	for root := range strings.Lines(cfg.Setting(descriptor, "roots")) {
		if root = strings.TrimSpace(root); root != "" {
			linux = append(linux, "setfacl -R -x u:datactl '"+strings.ReplaceAll(root, "'", `'\''`)+"'")
		}
	}
	if len(linux) == 0 {
		return nil
	}
	return []connector.LeavingStep{{Title: "Take back the right to read these folders", Where: "On the host with the files, as root", Script: strings.Join(linux, "\n"),
		Note: "Needed only where you added an access control entry for the user datactl. If you put that user into a group instead, take it out of the group. Unmount shares that were mounted only for datactl."}}
}
