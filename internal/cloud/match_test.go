package cloud

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/azureblob"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/connector/gcs"
	"github.com/ctlplne/datactl/internal/connector/mongodb"
	"github.com/ctlplne/datactl/internal/connector/mysql"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/connector/redis"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

func init() {
	s3.Register()
	azureblob.Register()
	gcs.Register()
	postgres.Register()
	mysql.Register()
	mongodb.Register()
	redis.Register()
}

func found(kind, name string, extra ...string) *store {
	a := map[string]string{cloudstore.AttrType: kind, cloudstore.AttrName: name}
	for i := 0; i+1 < len(extra); i += 2 {
		a[extra[i]] = extra[i+1]
	}
	return &store{name: name, account: "111111111111", region: "eu-west-1", attrs: a}
}

func source(kind string, settings map[string]string) *reader {
	return &reader{id: "src_x", name: "S", kind: kind, status: "active", readMode: "sample", settings: settings, listed: true, visible: true, containers: map[string]bool{},
		hosts: endpointsOf(kind, settings)}
}

func TestASourceCoversOnlyWhatItNamesExactly(t *testing.T) {
	bucket := found("s3_bucket", "reports")
	database := found("rds_instance", "shop", cloudstore.AttrEndpoints, "shop.abc.eu-west-1.rds.amazonaws.com:5432")
	pg := map[string]string{"hosts": "shop.abc.eu-west-1.rds.amazonaws.com", "user": "u", "database": "*"}
	change := func(r *reader, f func(*reader)) *reader { f(r); return r }
	for name, c := range map[string]struct {
		store *store
		by    *reader
		want  string
		limit string
	}{
		"a bucket that is named":        {bucket, source("s3", map[string]string{"buckets": "a, reports", "credential_mode": "static"}), Covered, ""},
		"a bucket with a longer name":   {bucket, source("s3", map[string]string{"buckets": "reports-2"}), NotCovered, ""},
		"a bucket of another store":     {bucket, source("s3", map[string]string{"buckets": "reports", "endpoint": "https://minio.example.com"}), NotCovered, ""},
		"a bucket that was listed":      {bucket, change(source("s3", nil), func(r *reader) { r.containers["reports"] = true }), Covered, ""},
		"the same account, not listed":  {bucket, change(source("s3", nil), func(r *reader) { r.listed, r.identity = false, "arn:aws:iam::111111111111:user/x" }), Partly, "not listed anything"},
		"the same account, listed":      {bucket, change(source("s3", nil), func(r *reader) { r.identity = "arn:aws:iam::111111111111:user/x" }), NotCovered, ""},
		"a paused source":               {bucket, change(source("s3", map[string]string{"buckets": "reports"}), func(r *reader) { r.status = "paused" }), Partly, "paused"},
		"metadata only":                 {bucket, change(source("s3", map[string]string{"buckets": "reports"}), func(r *reader) { r.readMode = "metadata" }), Partly, "content"},
		"a scope that leaves parts out": {bucket, change(source("s3", map[string]string{"buckets": "reports"}), func(r *reader) { r.scoped = true }), Partly, "scope"},
		"a database at its address":     {database, source("postgres", pg), Covered, ""},
		"another port":                  {database, source("postgres", map[string]string{"hosts": pg["hosts"], "port": "6000", "user": "u", "database": "*"}), NotCovered, ""},
		"one database of the server":    {database, source("postgres", map[string]string{"hosts": pg["hosts"], "user": "u", "database": "orders"}), Partly, "orders"},
		"another host":                  {database, source("postgres", map[string]string{"hosts": "shop.abc.eu-west-1.rds.amazonaws.com.example.net", "user": "u", "database": "*"}), NotCovered, ""},
		"a storage account":             {found("azure_storage_account", "lake"), source("azureblob", map[string]string{"account": "Lake"}), Covered, ""},
		"some containers of it":         {found("azure_storage_account", "lake"), source("azureblob", map[string]string{"account": "lake", "containers": "raw"}), Partly, "containers"},
		"a gcs bucket":                  {found("gcs_bucket", "reports"), source("gcs", map[string]string{"buckets": "reports"}), Covered, ""},
		"an s3 source and a gcs bucket": {found("gcs_bucket", "reports"), source("s3", map[string]string{"buckets": "reports"}), NotCovered, ""},
	} {
		m := matches(c.store, []*reader{c.by})
		if got := coverage(m); got != c.want {
			t.Errorf("%s: %s, want %s (%+v)", name, got, c.want, m)
			continue
		}
		if c.limit != "" && !strings.Contains(strings.Join(m[0].Limits, "; "), c.limit) {
			t.Errorf("%s: limits %v do not name %q", name, m[0].Limits, c.limit)
		}
	}
}

func TestEveryProposalUsesSettingsThatTheConnectorHas(t *testing.T) {
	const endpoint = "db.example.amazonaws.com:1234"
	for _, s := range []*store{
		found("s3_bucket", "b"),
		found("azure_storage_account", "a"),
		found("gcs_bucket", "b"),
		found("rds_instance", "a", "engine", "postgres", "endpoints", endpoint),
		found("aurora_cluster", "a", "engine", "aurora-mysql", "endpoints", endpoint),
		found("rds_instance", "a", "engine", "mariadb", "endpoints", endpoint),
		found("docdb_cluster", "a", "engine", "docdb", "endpoints", endpoint),
		found("elasticache_replication_group", "a", "category", "cache", "engine", "valkey", "endpoints", endpoint),
		found("cloudsql_instance", "a", "engine", "postgres", "endpoints", "203.0.113.9:5432"),
	} {
		p, why := propose(s)
		if p == nil {
			t.Errorf("%s %s: no proposal: %s", s.kind(), s.attrs["engine"], why)
			continue
		}
		filled := map[string]string{"user": "u", "credential_mode": "static", "access_key_id": "k"}
		for k, v := range p.Settings {
			filled[k] = v
		}
		if p.Kind != "azureblob" && p.Kind != "gcs" && p.Kind != "s3" && len(endpointsOf(p.Kind, filled)) == 0 {
			t.Errorf("%s: the %s connector does not accept %v", s.kind(), p.Kind, filled)
		}
		for k := range p.Settings {
			if !hasSetting(p.Kind, k) {
				t.Errorf("%s: connector %s has no setting %q", s.kind(), p.Kind, k)
			}
		}
		if slices.ContainsFunc(p.StillNeeded, func(k string) bool { return p.Settings[k] != "" }) {
			t.Errorf("%s: still needed although filled in: %v", s.kind(), p.StillNeeded)
		}
	}
	for _, s := range []*store{
		found("dynamodb_table", "t", "engine", "dynamodb", "category", "nosql"),
		found("rds_snapshot", "s", "engine", "postgres", "category", "copy"),
		found("rds_instance", "a", "engine", "postgres"), // no address
	} {
		if p, why := propose(s); p != nil || why == "" {
			t.Errorf("%s: proposal %+v, reason %q", s.kind(), p, why)
		}
	}
}

func TestWhatMattersMostComesFirst(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	inside := map[string]bool{"111111111111": true, "222222222222": true}
	reasons, score := matters(found("s3_bucket", "b", "public", "yes", "encrypted", "no", "backup", "no", "shared_with", "222222222222 999999999999",
		"last_used", "2025-01-01T00:00:00Z"), inside, now)
	var codes []string
	for _, r := range reasons {
		codes = append(codes, r.Code)
	}
	if want := []string{"public", "shared_outside", "unencrypted", "no_backup", "unused", "shared"}; !slices.Equal(codes, want) || score != 188 {
		t.Errorf("%v %d", codes, score)
	}
	if !strings.Contains(reasons[1].Detail, "999999999999") || strings.Contains(reasons[1].Detail, "222222222222") {
		t.Errorf("outside: %q", reasons[1].Detail)
	}
	_, unknown := matters(found("s3_bucket", "b", "public", "unknown", "encrypted", "unknown", "backup", "unknown"), inside, now)
	_, safe := matters(found("s3_bucket", "b", "public", "no", "encrypted", "yes", "backup", "yes"), inside, now)
	if unknown <= safe {
		t.Errorf("an unknown answer counts as much as a safe one: %d %d", unknown, safe)
	}
}

func hasSetting(kind, key string) bool {
	c, ok := connector.Lookup(kind)
	return ok && slices.ContainsFunc(c.Descriptor().Settings, func(s connector.Setting) bool { return s.Key == key })
}
