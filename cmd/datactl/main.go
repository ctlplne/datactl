// Command datactl is the product: control plane, worker, gateway and host
// tools in one program.
package main

import (
	"os"

	"github.com/ctlplne/datactl/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:])) }
