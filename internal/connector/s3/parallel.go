package s3

// ParallelReads is the number of requests that the budget lets run at once. A
// byte budget is paced for each stream apart, so under one there is one stream.
func (s *session) ParallelReads() int {
	if s.bps > 0 {
		return 1
	}
	return cap(s.ins.sem)
}
