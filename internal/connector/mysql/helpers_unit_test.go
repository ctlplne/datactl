package mysql

import (
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func cfgWithPolicy(p *netx.Policy) connector.Config {
	return connector.Config{SourceID: "src_t", Net: p}
}

func connectorScope() connector.Scope { return connector.Scope{} }
