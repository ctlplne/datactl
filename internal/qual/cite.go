package qual

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Commit returns the commit that a recorded run was made from.
func Commit(dir, run string) (string, error) {
	var runs Runs
	if err := load(filepath.Join(dir, "runs.yaml"), &runs); err != nil {
		return "", err
	}
	i := slices.IndexFunc(runs.Runs, func(r Run) bool { return r.ID == run })
	if i < 0 {
		return "", fmt.Errorf("runs.yaml has no run %s", run)
	}
	if !commitID.MatchString(runs.Runs[i].Commit) {
		return "", fmt.Errorf("commit %q of run %s is not a commit id", runs.Runs[i].Commit, run)
	}
	return runs.Runs[i].Commit, nil
}

// Citations is what one run adds to the capability ledger.
type Citations struct {
	Text   []byte   // the new capabilities.yaml
	Proofs int      // proofs that name the run now
	Real   []string // capabilities that have real evidence now and are not called verified
}

// Cite enters a recorded run as evidence. Every proof without a run that ran and
// passed in it names it, and every capability gets the kind of its strongest
// proof that passed. then is the tree of the run's commit: a test that was
// written later did not run, however green the run was. Whether a capability is
// verified stays the decision of a person.
func Cite(dir, run, then string) (*Citations, error) {
	l, problems := loadLedgers(dir)
	if !l.capsOK || !l.runsOK {
		return nil, fmt.Errorf("the ledgers cannot be read: %v", problems)
	}
	repo, err := scanRepo(then)
	if err != nil {
		return nil, err
	}
	text, err := os.ReadFile(filepath.Join(dir, "capabilities.yaml"))
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(text, &doc); err != nil {
		return nil, err
	}
	list := field(doc.Content[0], "capabilities")
	if list == nil || len(list.Content) != len(l.caps.Capabilities) {
		return nil, errors.New("capabilities.yaml has another shape than expected")
	}
	lines := strings.Split(string(text), "\n")
	added := map[int]string{} // text to insert after a line
	out := &Citations{}
	for i, cp := range l.caps.Capabilities {
		node := list.Content[i]
		strongest := 0
		for j, p := range cp.Proof {
			if p.Run == "" {
				one := p
				one.Run = run
				if passedThen(one, repo, l.runs) {
					kind := key(field(node, "proof").Content[j], "kind")
					if kind == nil || field(node, "proof").Content[j].Style&yaml.FlowStyle != 0 {
						return nil, fmt.Errorf("%s: write each field of a proof on its own line", cp.ID)
					}
					added[kind.Line] = strings.Repeat(" ", kind.Column-1) + "run: " + run
					p = one
					out.Proofs++
				}
			}
			// An older run is judged by its own rules when the ledgers are checked.
			if p.Run != "" {
				strongest = max(strongest, slices.Index(evidenceKinds, p.Kind))
			}
		}
		if v := field(node, "evidence"); v != nil && v.Value != evidenceKinds[strongest] {
			row := lines[v.Line-1]
			lines[v.Line-1] = row[:v.Column-1] + evidenceKinds[strongest] + strings.TrimPrefix(row[v.Column-1:], v.Value)
		}
		if evidenceKinds[strongest] == "real" && cp.Status == "implemented" {
			out.Real = append(out.Real, cp.ID)
		}
	}
	var b strings.Builder
	for i, row := range lines {
		b.WriteString(row)
		if i < len(lines)-1 {
			b.WriteByte('\n')
		}
		if more := added[i+1]; more != "" {
			b.WriteString(more + "\n")
		}
	}
	out.Text = []byte(b.String())
	return out, nil
}

// passedThen says whether a proof existed at the commit of its run and passed.
func passedThen(p Proof, then *repository, runs Runs) bool {
	suite, problem := then.resolve(p)
	i := slices.IndexFunc(runs.Runs, func(r Run) bool { return r.ID == p.Run })
	return problem == "" && i >= 0 && runs.Runs[i].proves(suite, p)
}

// field returns the value and key the name of a field of a mapping.
func field(m *yaml.Node, name string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == name {
			return m.Content[i+1]
		}
	}
	return nil
}

func key(m *yaml.Node, name string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == name {
			return m.Content[i]
		}
	}
	return nil
}
