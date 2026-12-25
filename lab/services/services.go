// Package services runs the lab's independent receivers, model double, tool
// server and sample applications.
package services

import (
	"slices"

	"github.com/ctlplne/datactl/lab/agent"
	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/services/estate"
	"github.com/ctlplne/datactl/lab/services/files"
	"github.com/ctlplne/datactl/lab/services/model"
	"github.com/ctlplne/datactl/lab/services/receiver"
	"github.com/ctlplne/datactl/lab/services/smtpd"
	"github.com/ctlplne/datactl/lab/services/tools"
	"github.com/ctlplne/datactl/lab/services/verify"
)

// Commands returns every service, estate, agent and verify command.
func Commands() []cli.Command {
	return slices.Concat(receiver.Commands(), model.Commands(), tools.Commands(), smtpd.Commands(),
		files.Commands(), estate.Commands(), agent.Commands(), verify.Commands())
}
