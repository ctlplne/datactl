package mysql

// discardLogger swallows the driver's own log lines. They can quote the
// server's error text and the address of the account, and the connector
// reports failures through typed errors instead.
type discardLogger struct{}

func (discardLogger) Print(...any) {}
