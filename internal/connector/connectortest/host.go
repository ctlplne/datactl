package connectortest

import (
	"context"
	"os"
)

// ReadFile stands in for the places that the operator of a host sets aside.
// In the product, secretref.Place decides which files a source may name.
func ReadFile(_ context.Context, path string) ([]byte, error) { return os.ReadFile(path) }
