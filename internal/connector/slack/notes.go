package slack

import (
	"fmt"
	"slices"
)

// note records something that was left out and is no error.
func (s *session) note(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.left, text) {
		s.left = append(s.left, text)
	}
}

// unknownThread counts a thread whose replies Slack did not give.
func (s *session) unknownThread(channelID, ts string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lost == nil {
		s.lost = map[string]bool{}
	}
	if len(s.lost) < defaultMaxObjects {
		s.lost[channelID+"/"+ts] = true
	}
}

// Notes implements connector.Noter.
func (s *session) Notes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.left)
	if n := len(s.lost); n > 0 {
		word := "threads"
		if n == 1 {
			word = "thread"
		}
		out = append(out, fmt.Sprintf("the replies of %d %s could not be read, so what they hold is unknown", n, word))
	}
	return out
}
