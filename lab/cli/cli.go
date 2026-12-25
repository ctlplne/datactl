// Package cli holds the small command framework of the evaluation lab.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// Command is one lab command.
type Command struct {
	Name    string // may contain spaces, for example "dataset generate"
	Summary string
	Flags   func(fs *flag.FlagSet)
	Run     func(ctx context.Context, args []string) error
}

// Main runs the matching command and returns the process exit code.
func Main(ctx context.Context, program string, commands []Command, args []string, stderr io.Writer) int {
	slices.SortFunc(commands, func(a, b Command) int { return strings.Compare(a.Name, b.Name) })
	var best *Command
	used := 0
	for i := range commands {
		parts := strings.Fields(commands[i].Name)
		if len(args) >= len(parts) && slices.Equal(args[:len(parts)], parts) && len(parts) > used {
			best, used = &commands[i], len(parts)
		}
	}
	if best == nil {
		fmt.Fprintf(stderr, "%s runs parts of the datactl evaluation lab with fictional data.\n\n", program)
		for _, c := range commands {
			fmt.Fprintf(stderr, "  %-28s %s\n", c.Name, c.Summary)
		}
		if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
			return 0
		}
		return 2
	}
	fs := flag.NewFlagSet(program+" "+best.Name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	if best.Flags != nil {
		best.Flags(fs)
	}
	if err := fs.Parse(args[used:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := best.Run(ctx, fs.Args()); err != nil {
		fmt.Fprintf(os.Stderr, "%s %s: %v\n", program, best.Name, err)
		return 1
	}
	return 0
}
