package atlassian

import (
	"slices"
	"sync"
)

// notes collects what was left out and is no error (connector.Noter).
type notes struct {
	mu   sync.Mutex
	list []string
}

func (n *notes) note(text string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.Contains(n.list, text) {
		n.list = append(n.list, text)
	}
}

// Notes implements connector.Noter.
func (n *notes) Notes() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.list)
}
