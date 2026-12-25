// Command datactl-qual validates and summarises the qualification ledgers.
package main

import (
	"fmt"
	"os"

	"github.com/ctlplne/datactl/internal/qual"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "check" {
		fmt.Fprintln(os.Stderr, "usage: datactl-qual check [qualification-dir]")
		os.Exit(2)
	}
	dir := "qualification"
	if len(os.Args) > 2 {
		dir = os.Args[2]
	}
	problems, err := qual.CheckDir(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "datactl-qual:", err)
		os.Exit(1)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, p)
		}
		fmt.Fprintf(os.Stderr, "%d problem(s) in %s\n", len(problems), dir)
		os.Exit(1)
	}
	fmt.Println("qualification ledgers are consistent")
}
