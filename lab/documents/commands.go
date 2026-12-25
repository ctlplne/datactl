// Package documents writes an independent, labelled corpus of realistic
// files: letters, contracts, spreadsheets, logs, source code, configuration
// and many look-alikes that are not sensitive. It exists to catch detectors
// that work only on the wording their author had in mind.
//
// The labels are produced while the files are written: every sensitive value
// is recorded with its class and place at the moment it is placed, and a
// separate checker (package check) re-reads the files to confirm them. No
// product code is run or read to make or grade the corpus.
package documents

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/ctlplne/datactl/lab/cli"
	"github.com/ctlplne/datactl/lab/documents/check"
)

// Commands returns the documents commands.
func Commands() []cli.Command {
	var gen struct {
		out, labels, split string
		seed               uint64
	}
	var ver struct{ out, labels string }
	var desc struct{ labels string }
	return []cli.Command{
		{Name: "documents generate", Summary: "write the labelled document corpus of one split (dev, test, blind or practice) and its labels",
			Flags: func(fs *flag.FlagSet) {
				fs.StringVar(&gen.out, "out", "", "directory for the documents the product may read")
				fs.StringVar(&gen.labels, "labels", "", "directory for labels.jsonl; must not be inside --out")
				fs.StringVar(&gen.split, "split", "dev", "dev, test, blind or practice; people who work on detectors must not read the sources of test or blind")
				fs.Uint64Var(&gen.seed, "seed", 1, "seed; the same seed gives byte-identical output")
			},
			Run: func(_ context.Context, _ []string) error {
				if err := Generate(gen.out, gen.labels, gen.seed, gen.split); err != nil {
					return err
				}
				return verifyDirs(gen.out, filepath.Join(gen.labels, "labels.jsonl"))
			}},
		{Name: "documents verify", Summary: "re-read every document with the independent checker and compare with the labels",
			Flags: func(fs *flag.FlagSet) {
				fs.StringVar(&ver.out, "out", "", "directory of the generated documents")
				fs.StringVar(&ver.labels, "labels", "", "directory holding labels.jsonl")
			},
			Run: func(_ context.Context, _ []string) error {
				return verifyDirs(ver.out, filepath.Join(ver.labels, "labels.jsonl"))
			}},
		{Name: "documents describe", Summary: "count the labelled corpus by class, language, type, format and split",
			Flags: func(fs *flag.FlagSet) {
				fs.StringVar(&desc.labels, "labels", "", "directory holding labels.jsonl files")
			},
			Run: func(_ context.Context, _ []string) error { return Describe(desc.labels, os.Stdout) }},
	}
}

func verifyDirs(out, labelsFile string) error {
	ls, err := check.ReadLabels(labelsFile)
	if err != nil {
		return err
	}
	problems := check.Verify(out, ls)
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, p)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d label problems in %d files", len(problems), len(ls))
	}
	fmt.Printf("checked %d files: every label held\n", len(ls))
	return nil
}

func readAllLabels(dir string) ([]Label, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no .jsonl label files in %s", dir)
	}
	var out []Label
	for _, m := range matches {
		f, err := os.Open(m)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			var l Label
			if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
				_ = f.Close()
				return nil, err
			}
			out = append(out, l)
		}
		_ = f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Describe prints counts of the labelled corpus.
func Describe(dir string, w *os.File) error {
	if dir == "" {
		return fmt.Errorf("--labels is required")
	}
	ls, err := readAllLabels(dir)
	if err != nil {
		return err
	}
	section := func(title string, m map[string]int) {
		fmt.Fprintf(w, "\n%s\n", title)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %-44s %6d\n", k, m[k])
		}
	}
	bySplit, byLang, byType, byFmt, byTier := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	classFiles, classValues, notFiles := map[string]int{}, map[string]int{}, map[string]int{}
	reserved := map[string]int{}
	for _, l := range ls {
		bySplit[l.Split]++
		byLang[l.Language]++
		byType[l.Department+"/"+l.DocType]++
		byFmt[l.Format]++
		byTier[l.Tier]++
		if l.ReservedUsed {
			reserved["reserved values"]++
		} else {
			reserved["ordinary-looking values"]++
		}
		for _, e := range l.Expected {
			classFiles[e.Class]++
			classValues[e.Class] += e.Count
		}
		for _, m := range l.MustNot {
			notFiles[m.Class]++
		}
	}
	fmt.Fprintf(w, "%d labelled files\n", len(ls))
	section("by split", bySplit)
	section("by language", byLang)
	section("by format", byFmt)
	section("by expected tier", byTier)
	section("by value style", reserved)
	section("by document type (department/type)", byType)
	section("expected classes: files carrying the class", classFiles)
	section("expected classes: total values", classValues)
	section("must-not-report classes: files", notFiles)
	return nil
}
