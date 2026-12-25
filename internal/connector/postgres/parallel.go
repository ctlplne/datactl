package postgres

// ParallelReads is the number of connections that the budget allows; every read
// of a table holds one.
func (s *session) ParallelReads() int { return cap(s.slots) }
