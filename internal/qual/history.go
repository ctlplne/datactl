package qual

import "path/filepath"

// Commits lists every commit that the ledgers name, with where it is named. The
// caller compares them with the history: a commit that was left behind on a
// branch proves nothing to whoever reads the public repository.
func Commits(dir string) (map[string][]Problem, error) {
	l, problems := loadLedgers(dir)
	if len(problems) > 0 {
		return nil, problems[0]
	}
	out := map[string][]Problem{}
	add := func(file, item, commit, what string) {
		if commitID.MatchString(commit) {
			out[commit] = append(out[commit], Problem{File: filepath.Join(dir, file), Item: item, Text: what + " " + commit + " is not in this history"})
		}
	}
	for _, r := range l.runs.Runs {
		add("runs.yaml", r.ID, r.Commit, "commit")
	}
	for _, f := range l.findings.Findings {
		add("findings.yaml", f.ID, f.Fix, "fix")
	}
	return out, nil
}
