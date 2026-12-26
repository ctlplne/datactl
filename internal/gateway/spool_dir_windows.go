package gateway

// syncDirectory does nothing: Windows does not open a directory for a flush.
func syncDirectory(string) error { return nil }
