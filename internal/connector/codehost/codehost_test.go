package codehost

import (
	"strings"
	"testing"
	"time"
)

func TestAddedLinesAndHowFarBack(t *testing.T) {
	if got := Added("@@ -1 +1 @@\n-old\n+new\n context\n+more"); got != "new\nmore\n" {
		t.Errorf("%q", got)
	}
	h := History{Days: 30, Commits: 5}
	at := time.Date(2026, 3, 20, 15, 0, 0, 0, time.UTC)
	if got := h.Since(at); got != time.Date(2026, 2, 18, 0, 0, 0, 0, time.UTC) {
		t.Errorf("%v", got)
	}
	if got := h.Looked("r", time.Time{}); !strings.Contains(got, "30 days") {
		t.Errorf("%q", got)
	}
	if got := h.Looked("r", at); !strings.Contains(got, "2026-03-20") || !strings.Contains(got, "history_commits") {
		t.Errorf("%q", got)
	}
	if !LFSPointer([]byte("version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 1\n")) || LFSPointer([]byte("text")) {
		t.Error("pointer")
	}
}

func FuzzAdded(f *testing.F) {
	f.Add("@@\n+x\n-y")
	f.Fuzz(func(t *testing.T, patch string) {
		if len(Added(patch)) > len(patch)+1 {
			t.Fatal("more was added than there is")
		}
	})
}
