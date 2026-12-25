package files

// defaultParallel is how many files are read at once when the source sets no
// number of its own.
const defaultParallel = 4

// ParallelReads is the number of files that the budget lets be open at once. A
// byte budget is paced for each stream apart, so under one there is one stream.
func (s *session) ParallelReads() int {
	switch n := s.cfg.Budget.MaxConcurrency; {
	case s.bytes > 0:
		return 1
	case n > 0:
		return n
	}
	return defaultParallel
}
