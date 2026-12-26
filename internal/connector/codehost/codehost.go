// Package codehost holds what the connectors for code hosting services read in
// the same way: the lines that a commit added, the bounds on how far back
// history is read and how that is said, and Git LFS pointers.
package codehost

import (
	"strconv"
	"strings"
	"time"
)

// Added returns the lines that a patch of unified diff hunks added.
func Added(patch string) string {
	var b strings.Builder
	for _, line := range strings.Split(patch, "\n") {
		if v, ok := strings.CutPrefix(line, "+"); ok {
			b.WriteString(v + "\n")
		}
	}
	return b.String()
}

// LFSPointer reports the small file that Git LFS keeps in place of content.
func LFSPointer(content []byte) bool {
	return len(content) < 1024 && strings.HasPrefix(string(content), "version https://git-lfs.github.com/spec/v1\n")
}

// History bounds how far back commits are read.
type History struct{ Days, Commits int }

// Since is the oldest time that is read.
func (h History) Since(now time.Time) time.Time {
	return now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -h.Days)
}

// Off says that no history is read.
const Off = "history is not read: history_days is 0"

// Looked says how far back the history of a repository was read. oldest is
// set when the limit on commits ended it early.
func (h History) Looked(repository string, oldest time.Time) string {
	if oldest.IsZero() {
		return "history was read back " + strconv.Itoa(h.Days) + " days; older commits were not looked at"
	}
	return "the history of " + repository + " was read back to " + oldest.UTC().Format(time.DateOnly) + " only: history_commits was reached; older commits were not looked at"
}
