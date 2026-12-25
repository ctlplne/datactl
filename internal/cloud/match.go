package cloud

import (
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

// Coverage states.
const (
	Covered    = "covered"
	Partly     = "partly"
	NotCovered = "not_covered"
)

// Kinds are the source kinds that find data stores.
var Kinds = []string{"aws_account", "azure_subscription", "gcp_project"}

// reader is a source that reads data, as the matching sees it.
type reader struct {
	id, name, kind, status, readMode string
	settings                         map[string]string
	scoped                           bool
	listed                           bool
	identity                         string          // what the last check saw
	containers                       map[string]bool // buckets that the source listed
	hosts                            []endpoint      // where its connector connects
	visible                          bool            // the caller may see the source
}

type endpoint struct {
	host string
	port int
}

// endpointsOf asks the connector of a source where its settings lead. It needs
// no secret and makes no connection.
func endpointsOf(kind string, settings map[string]string) []endpoint {
	c, ok := connector.Lookup(kind)
	if !ok || slices.Contains(Kinds, kind) {
		return nil
	}
	rules, err := c.Endpoints(connector.Config{Settings: settings})
	if err != nil {
		return nil
	}
	var out []endpoint
	for _, r := range rules {
		out = append(out, endpoint{strings.ToLower(strings.TrimSuffix(r.Host, ".")), r.Port})
	}
	return out
}

// store is one data store as it was found.
type store struct {
	id, source, sourceName, providerID, name, account, region string
	attrs                                                     map[string]string
	firstSeen                                                 time.Time
	missingSince, removedAt, publicSince                      *time.Time
}

func (s *store) kind() string { return s.attrs[cloudstore.AttrType] }

// Match says that a source reads a store.
type Match struct {
	SourceID string   `json:"source_id,omitempty"`
	Name     string   `json:"name,omitempty"`
	Kind     string   `json:"kind,omitempty"`
	Hidden   bool     `json:"hidden,omitempty" doc:"A source that you may not see reads it"`
	Basis    string   `json:"basis" doc:"Why datactl thinks so"`
	Limits   []string `json:"limits,omitempty" doc:"Why the source may not read all of it; empty means covered"`
}

func splitList(v string) []string {
	var out []string
	for x := range strings.SplitSeq(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// matches says which sources read a store. A match needs an exact name,
// account or address; a name that merely looks alike is not one.
func matches(s *store, readers []*reader) []Match {
	var out []Match
	name := s.attrs[cloudstore.AttrName]
	for _, r := range readers {
		var basis string
		var limits []string
		switch s.kind() {
		case "s3_bucket":
			if r.kind != "s3" || r.settings["endpoint"] != "" || r.settings["flavor"] != "" && r.settings["flavor"] != "aws" {
				continue
			}
			named := splitList(r.settings["buckets"])
			switch {
			case r.containers[name]:
				basis = "the source listed the bucket"
			case slices.Contains(named, name):
				basis = "the bucket is named in the settings of the source"
			case len(named) == 0 && !r.listed && strings.Contains(r.identity, ":"+s.account+":"):
				basis = "the source signs in to the account of the bucket"
			default:
				continue
			}
		case "azure_storage_account":
			if r.kind != "azureblob" || !strings.EqualFold(r.settings["account"], name) {
				continue
			}
			basis = "the source reads this storage account"
			if r.settings["containers"] != "" {
				limits = append(limits, "it reads only the containers that its settings name")
			}
		case "gcs_bucket":
			if r.kind != "gcs" || r.settings["endpoint"] != "" {
				continue
			}
			switch {
			case r.containers[name]:
				basis = "the source listed the bucket"
			case slices.Contains(splitList(r.settings["buckets"]), name):
				basis = "the bucket is named in the settings of the source"
			default:
				continue
			}
		default:
			host := ""
			for _, v := range strings.Fields(s.attrs[cloudstore.AttrEndpoints]) {
				h, port := v, 0
				if a, p, err := net.SplitHostPort(v); err == nil {
					h = a
					port, _ = strconv.Atoi(p)
				}
				if slices.ContainsFunc(r.hosts, func(e endpoint) bool { return e.host == h && (e.port == 0 || port == 0 || e.port == port) }) {
					host = v
					break
				}
			}
			if host == "" {
				continue
			}
			basis = "the source connects to " + host
			if db := r.settings["database"]; db != "" && db != "*" && db != "all" {
				limits = append(limits, "it is set up for the database "+db+"; other databases of this server may exist")
			}
			if db := r.settings["databases"]; db != "" && db != "*" {
				limits = append(limits, "it reads only the databases "+db)
			}
		}
		switch {
		case r.status != "active":
			limits = append(limits, "the source is "+r.status)
		case !r.listed:
			limits = append(limits, "the source has not listed anything yet")
		}
		if r.readMode == "metadata" {
			limits = append(limits, "the source does not inspect content")
		}
		if r.scoped {
			limits = append(limits, "the scope of the source leaves parts out")
		}
		m := Match{Basis: basis, Limits: limits, Kind: r.kind, Hidden: !r.visible}
		if r.visible {
			m.SourceID, m.Name = r.id, r.name
		} else {
			m.Basis = "a source that you may not see reads it"
		}
		out = append(out, m)
	}
	slices.SortStableFunc(out, func(a, b Match) int { return len(a.Limits) - len(b.Limits) })
	return out
}

func coverage(m []Match) string {
	switch {
	case len(m) == 0:
		return NotCovered
	case len(m[0].Limits) == 0:
		return Covered
	}
	return Partly
}

// Proposal is a source that would read a store, with everything that is known
// filled in. A person adds the credential and creates it.
type Proposal struct {
	Kind        string            `json:"kind"`
	Name        string            `json:"name"`
	Settings    map[string]string `json:"settings" doc:"Send as settings to create-source"`
	Scope       connector.Scope   `json:"scope"`
	StillNeeded []string          `json:"still_needed" doc:"Settings and secrets that you have to give"`
}

// connectorFor names the connector that reads a kind of store, or why none
// does.
func connectorFor(s *store) (kind, why string) {
	switch t := s.kind(); {
	case t == "s3_bucket":
		return "s3", ""
	case t == "azure_storage_account":
		return "azureblob", ""
	case t == "gcs_bucket":
		return "gcs", ""
	case s.attrs[cloudstore.AttrCategory] == "copy":
		return "", "datactl does not read snapshots, backups or images"
	}
	engine := strings.ToLower(s.attrs[cloudstore.AttrEngine])
	switch {
	case s.kind() == "docdb_cluster":
		return "mongodb", ""
	case strings.Contains(engine, "postgres"):
		return "postgres", ""
	case strings.Contains(engine, "mariadb"):
		return "mariadb", ""
	case strings.Contains(engine, "mysql"):
		return "mysql", ""
	case s.attrs[cloudstore.AttrCategory] == "cache" && (engine == "redis" || engine == "valkey"):
		return "redis", ""
	}
	return "", "no connector of datactl reads this kind of store"
}

func propose(s *store) (*Proposal, string) {
	kind, why := connectorFor(s)
	if kind == "" {
		return nil, why
	}
	c, ok := connector.Lookup(kind)
	if !ok {
		return nil, "this version has no connector of kind " + kind
	}
	name := s.attrs[cloudstore.AttrName]
	p := &Proposal{Kind: kind, Name: name + " (" + s.account + " " + s.region + ")", Settings: map[string]string{}, StillNeeded: []string{}}
	set := func(k, v string) {
		if v != "" {
			p.Settings[k] = v
		}
	}
	switch s.kind() {
	case "s3_bucket":
		set("flavor", "aws")
		set("region", s.region)
		set("buckets", name)
	case "azure_storage_account":
		set("account", name)
	case "gcs_bucket":
		set("project", s.account)
		set("buckets", name)
	default:
		var host, port string
		if f := strings.Fields(s.attrs[cloudstore.AttrEndpoints]); len(f) > 0 {
			if h, pt, err := net.SplitHostPort(f[0]); err == nil {
				host, port = h, pt
			} else {
				host = f[0]
			}
		}
		if host == "" {
			return nil, "the provider names no address for this store"
		}
		set("hosts", host)
		set("port", port)
		// Every database of the server.
		if kind == "postgres" {
			set("database", "*")
		} else {
			set("databases", "*")
		}
	}
	for _, x := range c.Descriptor().Settings {
		if (x.Required || x.Secret) && p.Settings[x.Key] == "" && x.Group == "" {
			p.StillNeeded = append(p.StillNeeded, x.Key)
		}
	}
	return p, ""
}
