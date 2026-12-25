// Command datactl-verify checks a datactl evidence bundle offline.
//
// It uses only the Go standard library and shares no code with the server. It
// was written from docs/reference/evidence-format.md. Trust comes from the
// public key that the reader supplies; a key inside the bundle never makes a
// bundle valid.
package main

import (
	"archive/zip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

const usage = `Usage: datactl-verify <file.zip> --key <file or text> [--key ...] [--checkpoint <file>] [--json]
       datactl-verify <export.zip> --key <file or text> --table <name> [--csv]

Checks an evidence bundle or a complete export of datactl.

  --key         The public key you received from the datactl operator over a separate
                path. Text like ed25519:evidence-manifest:... or a file with one key
                per line. Repeat it for old keys. Without a key nothing is trusted.
  --checkpoint  A signed checkpoint that you kept outside datactl (two lines: the
                statement and its base64 signature). The chain must reach it and
                match it. Repeatable.
  --json        Print the result as JSON.
  --table       Print one table of a complete export after the check, one JSON object
                per line. Nothing is printed when the check fails.
  --csv         With --table: print it for a spreadsheet.

Exit codes: 0 valid, 1 invalid, 2 valid with declared gaps, 3 could not check.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	var path string
	var keyArgs, cpArgs []string
	asJSON, asCSV, table := false, false, ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		next := func() (string, bool) {
			if hasVal {
				return val, true
			}
			if i+1 < len(args) {
				i++
				return args[i], true
			}
			return "", false
		}
		switch strings.TrimLeft(name, "-") {
		case "key", "k":
			if !strings.HasPrefix(a, "-") {
				break
			}
			v, ok := next()
			if !ok {
				fmt.Fprint(stderr, "--key needs a value.\n\n"+usage)
				return 3
			}
			keyArgs = append(keyArgs, v)
			continue
		case "checkpoint":
			if !strings.HasPrefix(a, "-") {
				break
			}
			v, ok := next()
			if !ok {
				fmt.Fprint(stderr, "--checkpoint needs a file.\n\n"+usage)
				return 3
			}
			cpArgs = append(cpArgs, v)
			continue
		case "json":
			if strings.HasPrefix(a, "-") {
				asJSON = true
				continue
			}
		case "csv":
			if strings.HasPrefix(a, "-") {
				asCSV = true
				continue
			}
		case "table":
			if !strings.HasPrefix(a, "-") {
				break
			}
			v, ok := next()
			if !ok {
				fmt.Fprint(stderr, "--table needs the name of a table.\n\n"+usage)
				return 3
			}
			table = v
			continue
		case "h", "help":
			if strings.HasPrefix(a, "-") {
				fmt.Fprint(stdout, usage)
				return 0
			}
		}
		if strings.HasPrefix(a, "-") || path != "" {
			fmt.Fprintf(stderr, "Unexpected argument %q.\n\n%s", a, usage)
			return 3
		}
		path = a
	}
	if path == "" {
		fmt.Fprint(stderr, usage)
		return 3
	}
	keys, err := loadKeys(keyArgs)
	if err != nil {
		fmt.Fprintf(stderr, "Key problem: %v\n", err)
		return 3
	}
	var ext []external
	for _, f := range cpArgs {
		e, err := readExternal(f)
		if err != nil {
			fmt.Fprintf(stderr, "Checkpoint problem: %v\n", err)
			return 3
		}
		ext = append(ext, e)
	}
	if table != "" {
		return showTable(path, keys, ext, table, asCSV, stdout, stderr)
	}
	rep := verify(path, keys, ext)
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		render(stdout, rep)
	}
	return rep.Exit
}

// showTable prints a table of an export that passed the check. Without a key
// nobody vouches for it, and it says so on the error output.
func showTable(path string, keys []publicKey, ext []external, table string, asCSV bool, stdout, stderr io.Writer) int {
	rep := verify(path, keys, ext)
	if rep.Exit == 1 || !rep.isExport {
		if rep.isExport {
			render(stderr, rep)
		} else {
			fmt.Fprintln(stderr, "This is not a complete export, so it has no tables. "+rep.Summary)
		}
		return max(rep.Exit, 1)
	}
	if rep.Exit == 3 {
		fmt.Fprintln(stderr, rep.Summary+" Signer: "+rep.Signer+".")
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		fmt.Fprintln(stderr, "The file cannot be read again.")
		return 3
	}
	defer func() { _ = zr.Close() }()
	v := &verifier{rep: &report{}, zr: zr, export: true}
	if !v.archive() {
		return 1
	}
	if err := v.printTable(table, asCSV, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	return rep.Exit
}

// readExternal reads the two-line form: statement, then base64 signature.
func readExternal(path string) (external, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return external{}, fmt.Errorf("%s cannot be read", path)
	}
	if len(raw) > 1<<20 {
		return external{}, fmt.Errorf("%s is too large for a checkpoint", path)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\r\n"), "\n")
	if len(lines) != 2 {
		return external{}, fmt.Errorf("%s must have two lines: the statement and its signature", path)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(lines[1]))
	if err != nil {
		return external{}, fmt.Errorf("%s: the second line is not a base64 signature", path)
	}
	return external{name: path, statement: []byte(lines[0]), signature: sig}, nil
}

var headline = map[string]string{
	"valid":           "VALID",
	"valid_with_gaps": "VALID, WITH DECLARED GAPS",
	"invalid":         "INVALID",
	"could_not_check": "COULD NOT CHECK",
}

func render(w io.Writer, r *report) {
	fmt.Fprintf(w, "%s\n\n%s\n\n", headline[r.Verdict], r.Summary)
	fmt.Fprintf(w, "File:    %s\n", r.File)
	fmt.Fprintf(w, "Signer:  %s\n", r.Signer)
	if b := r.Bundle; b != nil && r.isExport {
		fmt.Fprintf(w, "Export:  %v, everything of tenant %v, made %v by %v with %v\n", b["export"], b["tenant"], b["created_at"], b["requested_by"], b["product"])
	} else if b != nil {
		fmt.Fprintf(w, "Bundle:  export %v of tenant %v, made %v by %v with %v\n", b["export"], b["tenant"], b["created_at"], b["requested_by"], b["product"])
		if b["restricted"] == true {
			fmt.Fprintln(w, "         The requester could see only part of the data; the rest is declared as left out.")
		}
		if b["names_included"] == true {
			fmt.Fprintln(w, "         Names of people are included (people.json).")
		} else {
			fmt.Fprintln(w, "         People appear only as opaque references.")
		}
	}
	if len(r.Contents) > 0 {
		names := make([]string, 0, len(r.Contents))
		for n := range r.Contents {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Fprint(w, "Records: ")
		for i, n := range names {
			if i > 0 {
				fmt.Fprint(w, ", ")
			}
			fmt.Fprintf(w, "%s %d", n, r.Contents[n])
		}
		fmt.Fprintln(w)
	}
	if len(r.Findings) > 0 {
		fmt.Fprintln(w, "\nFindings:")
		for _, f := range r.Findings {
			where := ""
			if f.File != "" {
				where = " (" + f.File + ")"
			}
			fmt.Fprintf(w, "  %-9s %s%s: %s\n", f.Severity, f.Code, where, f.Detail)
		}
	}
	if len(r.Gaps) > 0 {
		fmt.Fprintln(w, "\nDeclared by the bundle as not included:")
		for _, g := range r.Gaps {
			fmt.Fprintf(w, "  %s: %s\n", g.Code, g.Detail)
		}
	}
	fmt.Fprintln(w, "\nWhat a valid result does not prove:")
	for _, p := range r.NotProof {
		fmt.Fprintf(w, "  - %s\n", p)
	}
	fmt.Fprintf(w, "\nExit code %d.\n", r.Exit)
}
