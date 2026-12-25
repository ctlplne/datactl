package azuresubscription

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

type service struct {
	name string
	list func(context.Context, *lister) error
}

var services []service

func init() {
	services = []service{
		{"storage", listStorage}, {"sql", listSQL}, {"sqlmi", listManagedInstances}, {"cosmos", listCosmos},
		{"postgres", listPostgres}, {"mysql", listMySQL}, {"synapse", listSynapse}, {"databricks", listDatabricks},
		{"search", listSearch}, {"keyvault", listKeyVaults}, {"disks", listDisks}, {"redis", listRedis}, {"managedredis", listManagedRedis},
	}
}

// resource is the part of a Resource Manager answer that every resource has.
type resource struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Kind       string            `json:"kind"`
	Location   string            `json:"location"`
	Tags       map[string]string `json:"tags"`
	Properties json.RawMessage   `json:"properties"`
	Raw        json.RawMessage   `json:"-"`
}

// each reads the resources of one type of a subscription.
func (l *lister) each(ctx context.Context, action, provider, version string, fn func(resource) error) error {
	return l.s.list(ctx, action, "/subscriptions/"+l.sub+"/providers/"+provider, url.Values{"api-version": {version}}, func(raw json.RawMessage) error {
		return item(action, raw, fn)
	})
}

func item(action string, raw json.RawMessage, fn func(resource) error) error {
	var r resource
	if err := json.Unmarshal(raw, &r); err != nil || !resourceID(r.ID) {
		return &apiError{action: action, code: "the answer could not be read", state: "unreadable"}
	}
	r.Raw = raw
	return fn(r)
}

// resourceID accepts the IDs that may become part of the address of a
// further read.
func resourceID(id string) bool {
	return strings.HasPrefix(id, "/subscriptions/") && len(id) < 1000 && !strings.ContainsAny(id, "?#%\\ \r\n") && !strings.Contains(id, "..") && !strings.Contains(id, "//")
}

// below reads a list under one resource.
func (l *lister) below(ctx context.Context, action, id, rest, version string, fn func(resource) error) error {
	parts := strings.Split(id, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return l.s.list(ctx, action, strings.Join(parts, "/")+rest, url.Values{"api-version": {version}}, func(raw json.RawMessage) error {
		return item(action, raw, fn)
	})
}

// props reads the properties that a caller asks for. A field that is not there
// stays unset, so that a pointer tells "not said" from false.
func props[T any](r resource) (T, bool) {
	var v T
	if len(r.Properties) == 0 {
		return v, false
	}
	return v, json.Unmarshal(r.Properties, &v) == nil
}

func base(r resource, kind, category string) cloudstore.Store {
	return cloudstore.Store{ID: r.ID, Type: kind, Category: category, Name: r.Name, Region: r.Location, Tags: r.Tags, Public: cloudstore.No, Extra: map[string]string{}}
}

func host(st *cloudstore.Store, name string, port int) {
	if u, err := url.Parse(name); err == nil && u.Host != "" {
		name = u.Hostname()
	}
	if name != "" {
		st.Endpoints = append(st.Endpoints, cloudstore.Endpoint{Host: strings.TrimSuffix(name, "."), Port: port})
	}
}

func yes(b bool) cloudstore.Answer {
	if b {
		return cloudstore.Yes
	}
	return cloudstore.No
}

func listStorage(ctx context.Context, l *lister) error {
	type account struct {
		PublicNetworkAccess   string `json:"publicNetworkAccess"`
		AllowBlobPublicAccess *bool  `json:"allowBlobPublicAccess"`
		AllowSharedKeyAccess  *bool  `json:"allowSharedKeyAccess"`
		IsHnsEnabled          bool   `json:"isHnsEnabled"`
		NetworkACLs           *struct {
			DefaultAction string `json:"defaultAction"`
		} `json:"networkAcls"`
		Encryption struct {
			KeySource string `json:"keySource"`
			Services  struct {
				Blob struct {
					Enabled *bool `json:"enabled"`
				} `json:"blob"`
			} `json:"services"`
		} `json:"encryption"`
		PrimaryEndpoints map[string]any `json:"primaryEndpoints"`
	}
	return l.each(ctx, "Microsoft.Storage/storageAccounts/read", "Microsoft.Storage/storageAccounts", "2026-09-01", func(r resource) error {
		p, ok := props[account](r)
		st := base(r, "azure_storage_account", "object")
		if !ok {
			st.Public = cloudstore.Unknown
			st.Miss("its properties could not be read")
			return l.store(st, found{})
		}
		for _, k := range []string{"blob", "dfs", "file"} {
			if v, _ := p.PrimaryEndpoints[k].(string); v != "" {
				host(&st, v, 443)
			}
		}
		if p.IsHnsEnabled {
			st.Extra["data_lake"] = "yes"
		}
		if e := p.Encryption.Services.Blob.Enabled; e != nil {
			st.Encrypted = yes(*e)
		}
		st.Key = p.Encryption.KeySource
		st.Backup = cloudstore.Unknown
		// Absent means enabled.
		st.Extra["shared_key_access"] = string(yes(p.AllowSharedKeyAccess == nil || *p.AllowSharedKeyAccess))
		// The meaning of an absent publicNetworkAccess is not stated; the
		// network rules decide then.
		open := p.PublicNetworkAccess != "Disabled" && p.PublicNetworkAccess != "SecuredByPerimeter" && (p.NetworkACLs == nil || p.NetworkACLs.DefaultAction != "Deny")
		st.Extra["public_network"] = string(yes(open))
		if open && (p.AllowBlobPublicAccess == nil || *p.AllowBlobPublicAccess) {
			var anonymous []string
			err := l.below(ctx, "Microsoft.Storage/storageAccounts/blobServices/containers/read", r.ID, "/blobServices/default/containers", "2026-09-01", func(c resource) error {
				v, _ := props[struct {
					PublicAccess string `json:"publicAccess"`
				}](c)
				if v.PublicAccess == "Blob" || v.PublicAccess == "Container" {
					anonymous = append(anonymous, c.Name)
				}
				return nil
			})
			switch {
			case len(anonymous) > 0:
				slices.Sort(anonymous)
				st.Expose("containers that anyone can read: " + strings.Join(anonymous[:min(len(anonymous), 10)], ", "))
			case err != nil:
				st.Miss(reason(err))
				st.Doubt("the account allows anonymous blob access and its containers could not be listed")
			}
		}
		return l.store(st, found{})
	})
}

func reason(err error) string {
	if e, ok := err.(*apiError); ok { //nolint:errorlint // the list returns it as it is
		if e.state == "denied" {
			return "denied: " + e.action
		}
		return "not read: " + e.action + " (" + e.code + ")"
	}
	return "not read"
}

// firewallRule is a rule of a database server; Redis names the addresses
// otherwise.
type firewallRule struct {
	Start      string `json:"startIpAddress"`
	End        string `json:"endIpAddress"`
	RedisStart string `json:"startIP"`
	RedisEnd   string `json:"endIP"`
}

// firewall records what the rules of a database server let in: the whole
// internet or a large part of it, or every customer of Azure.
func (l *lister) firewall(ctx context.Context, st *cloudstore.Store, action, id, version string, public string) {
	if public == "Disabled" || public == "SecuredByPerimeter" {
		st.Public = cloudstore.No
		return
	}
	azure := false
	err := l.below(ctx, action, id, "/firewallRules", version, func(r resource) error {
		rule, _ := props[firewallRule](r)
		if rule.Start == "" {
			rule.Start, rule.End = rule.RedisStart, rule.RedisEnd
		}
		from, e1 := netip.ParseAddr(rule.Start)
		to, e2 := netip.ParseAddr(rule.End)
		if e1 != nil || e2 != nil {
			st.Doubt("a firewall rule could not be read")
			return nil //nolint:nilerr // the store says it
		}
		switch {
		case from.IsUnspecified() && to.IsUnspecified():
			azure = true
		case from.Is4() && to.Is4() && span(to)-span(from) >= 1<<24-1:
			st.Expose("a firewall rule lets " + from.String() + " to " + to.String() + " in")
		}
		return nil
	})
	if err != nil {
		st.Miss(reason(err))
		st.Doubt("its firewall rules could not be read")
	}
	if azure {
		st.Doubt("the firewall lets every resource inside Azure in, of any customer")
	}
}

func span(a netip.Addr) int64 {
	b := a.As4()
	return int64(b[0])<<24 | int64(b[1])<<16 | int64(b[2])<<8 | int64(b[3])
}

func listSQL(ctx context.Context, l *lister) error {
	type server struct {
		PublicNetworkAccess string `json:"publicNetworkAccess"`
		Version             string `json:"version"`
		FQDN                string `json:"fullyQualifiedDomainName"`
	}
	return l.each(ctx, "Microsoft.Sql/servers/read", "Microsoft.Sql/servers", "2025-01-01", func(r resource) error {
		p, _ := props[server](r)
		st := base(r, "azure_sql_server", "relational")
		st.Engine, st.Version = "sqlserver", p.Version
		// Encryption and backups are settings of each database, which these
		// calls do not return.
		st.Encrypted, st.Backup = cloudstore.Unknown, cloudstore.Unknown
		host(&st, p.FQDN, 1433)
		l.firewall(ctx, &st, "Microsoft.Sql/servers/firewallRules/read", r.ID, "2025-01-01", p.PublicNetworkAccess)
		var databases []string
		err := l.below(ctx, "Microsoft.Sql/servers/databases/read", r.ID, "/databases", "2025-01-01", func(d resource) error {
			if d.Name != "master" && len(databases) < 200 {
				databases = append(databases, d.Name)
			}
			return nil
		})
		if err != nil {
			st.Miss(reason(err))
		}
		slices.Sort(databases)
		st.Extra["databases"] = strings.Join(databases, " ")
		return l.store(st, found{})
	})
}

func listManagedInstances(ctx context.Context, l *lister) error {
	type instance struct {
		PublicData bool   `json:"publicDataEndpointEnabled"`
		FQDN       string `json:"fullyQualifiedDomainName"`
		Storage    int64  `json:"storageSizeInGB"`
	}
	return l.each(ctx, "Microsoft.Sql/managedInstances/read", "Microsoft.Sql/managedInstances", "2025-01-01", func(r resource) error {
		p, _ := props[instance](r)
		st := base(r, "azure_sql_managed_instance", "relational")
		st.Engine, st.Size = "sqlserver", p.Storage<<30
		st.Encrypted, st.Backup = cloudstore.Unknown, cloudstore.Unknown
		host(&st, p.FQDN, 1433)
		if p.PublicData {
			st.Doubt("it has a public data endpoint; the network security group of its subnet is not read")
		}
		return l.store(st, found{})
	})
}

func listCosmos(ctx context.Context, l *lister) error {
	type account struct {
		PublicNetworkAccess string `json:"publicNetworkAccess"`
		IPRules             []any  `json:"ipRules"`
		VNetFilter          bool   `json:"isVirtualNetworkFilterEnabled"`
		Endpoint            string `json:"documentEndpoint"`
		KeyURI              string `json:"keyVaultKeyUri"`
		DisableLocalAuth    bool   `json:"disableLocalAuth"`
		Backup              *struct {
			Type string `json:"type"`
		} `json:"backupPolicy"`
	}
	return l.each(ctx, "Microsoft.DocumentDB/databaseAccounts/read", "Microsoft.DocumentDB/databaseAccounts", "2026-07-15", func(r resource) error {
		p, _ := props[account](r)
		st := base(r, "cosmos_account", "nosql")
		st.Engine, st.Key = "cosmosdb", p.KeyURI
		st.Encrypted = cloudstore.Yes // always, by the service
		if p.Backup != nil {
			st.Backup, st.BackupNote = cloudstore.Yes, p.Backup.Type+" backup"
		}
		host(&st, p.Endpoint, 443)
		st.Extra["public_network"] = string(yes(p.PublicNetworkAccess != "Disabled" && len(p.IPRules) == 0 && !p.VNetFilter))
		st.Extra["key_access"] = string(yes(!p.DisableLocalAuth))
		return l.store(st, found{})
	})
}

type flexible struct {
	Version string `json:"version"`
	FQDN    string `json:"fullyQualifiedDomainName"`
	Network struct {
		PublicNetworkAccess string `json:"publicNetworkAccess"`
	} `json:"network"`
	Backup struct {
		Days *int32 `json:"backupRetentionDays"`
	} `json:"backup"`
	Storage struct {
		GB int64 `json:"storageSizeGB"`
	} `json:"storage"`
	Encryption struct {
		Type string `json:"type"`
	} `json:"dataEncryption"`
}

func (l *lister) flexibleServers(ctx context.Context, provider, version, engine string, port int, kind string) error {
	action := "Microsoft." + provider + "/flexibleServers/read"
	return l.each(ctx, action, "Microsoft."+provider+"/flexibleServers", version, func(r resource) error {
		p, _ := props[flexible](r)
		st := base(r, kind, "relational")
		st.Engine, st.Version, st.Size = engine, p.Version, p.Storage.GB<<30
		st.Encrypted, st.Backup = cloudstore.Unknown, cloudstore.Unknown
		if p.Encryption.Type != "" {
			st.Encrypted, st.Key = cloudstore.Yes, p.Encryption.Type
		}
		if p.Backup.Days != nil {
			st.Backup = yes(*p.Backup.Days > 0)
		}
		host(&st, p.FQDN, port)
		l.firewall(ctx, &st, "Microsoft."+provider+"/flexibleServers/firewallRules/read", r.ID, version, p.Network.PublicNetworkAccess)
		return l.store(st, found{})
	})
}

func listPostgres(ctx context.Context, l *lister) error {
	return l.flexibleServers(ctx, "DBforPostgreSQL", "2026-10-01", "postgres", 5432, "azure_postgres_server")
}

func listMySQL(ctx context.Context, l *lister) error {
	return l.flexibleServers(ctx, "DBforMySQL", "2024-12-30", "mysql", 3306, "azure_mysql_server")
}

// apiStore lists a service that answers with an API to callers who sign in.
func (l *lister) apiStore(ctx context.Context, provider, typ, version, kind, category string, fill func(resource, *cloudstore.Store) found) error {
	return l.each(ctx, "Microsoft."+provider+"/"+typ+"/read", "Microsoft."+provider+"/"+typ, version, func(r resource) error {
		st := base(r, kind, category)
		st.Encrypted, st.Backup = cloudstore.Unknown, cloudstore.Unknown
		f := fill(r, &st)
		return l.store(st, f)
	})
}

type networked struct {
	PublicNetworkAccess string `json:"publicNetworkAccess"`
}

func network(st *cloudstore.Store, access string) {
	// Disabled and SecuredByPerimeter are not open to all networks.
	st.Extra["public_network"] = string(yes(!strings.EqualFold(access, "disabled") && !strings.EqualFold(access, "SecuredByPerimeter")))
}

func listSynapse(ctx context.Context, l *lister) error {
	return l.apiStore(ctx, "Synapse", "workspaces", "2021-06-01", "synapse_workspace", "analytics", func(r resource, st *cloudstore.Store) found {
		p, _ := props[struct {
			networked
			Endpoints map[string]string `json:"connectivityEndpoints"`
			Lake      struct {
				URL string `json:"accountUrl"`
			} `json:"defaultDataLakeStorage"`
		}](r)
		network(st, p.PublicNetworkAccess)
		host(st, p.Endpoints["sql"], 1433)
		st.Extra["reads_from"] = p.Lake.URL
		return found{}
	})
}

func listDatabricks(ctx context.Context, l *lister) error {
	return l.apiStore(ctx, "Databricks", "workspaces", "2026-01-01", "databricks_workspace", "analytics", func(r resource, st *cloudstore.Store) found {
		p, _ := props[struct {
			networked
			URL string `json:"workspaceUrl"`
		}](r)
		network(st, p.PublicNetworkAccess)
		host(st, p.URL, 443)
		return found{}
	})
}

func listSearch(ctx context.Context, l *lister) error {
	return l.apiStore(ctx, "Search", "searchServices", "2026-11-01", "ai_search_service", "search", func(r resource, st *cloudstore.Store) found {
		p, _ := props[struct {
			networked
			Endpoint string `json:"endpoint"`
		}](r)
		network(st, p.PublicNetworkAccess)
		host(st, p.Endpoint, 443)
		return found{}
	})
}

type vaultPolicy struct {
	ObjectID    string `json:"objectId"`
	Permissions struct {
		Secrets      []string `json:"secrets"`
		Keys         []string `json:"keys"`
		Certificates []string `json:"certificates"`
	} `json:"permissions"`
}

func listKeyVaults(ctx context.Context, l *lister) error {
	return l.apiStore(ctx, "KeyVault", "vaults", "2024-11-01", "key_vault", "secret", func(r resource, st *cloudstore.Store) found {
		p, _ := props[struct {
			networked
			URI      string        `json:"vaultUri"`
			RBAC     bool          `json:"enableRbacAuthorization"`
			Policies []vaultPolicy `json:"accessPolicies"`
		}](r)
		network(st, p.PublicNetworkAccess)
		host(st, p.URI, 443)
		st.Encrypted = cloudstore.Yes
		return found{rbacVault: p.RBAC, policies: p.Policies[:min(len(p.Policies), 1024)]}
	})
}

type disk struct {
	NetworkAccessPolicy string `json:"networkAccessPolicy"`
	PublicNetworkAccess string `json:"publicNetworkAccess"`
	SizeGB              int64  `json:"diskSizeGB"`
	State               string `json:"diskState"`
	Created             string `json:"timeCreated"`
	Encryption          struct {
		Type string `json:"type"`
	} `json:"encryption"`
	CreationData struct {
		Source string `json:"sourceResourceId"`
	} `json:"creationData"`
}

func diskStore(r resource, kind, category string) (cloudstore.Store, disk) {
	p, _ := props[disk](r)
	st := base(r, kind, category)
	st.Size, st.Encrypted = p.SizeGB<<30, cloudstore.Unknown
	if p.Encryption.Type != "" {
		st.Encrypted, st.Key = cloudstore.Yes, p.Encryption.Type
	}
	if t, err := time.Parse(time.RFC3339, p.Created); err == nil {
		st.Created = t
	}
	// A download link needs a role that may make it.
	st.Extra["public_network"] = string(yes(p.NetworkAccessPolicy == "AllowAll" && p.PublicNetworkAccess != "Disabled"))
	return st, p
}

// listDisks reads disks and snapshots. A disk that has a snapshot has a copy.
func listDisks(ctx context.Context, l *lister) error {
	var disks []cloudstore.Store
	err := l.each(ctx, "Microsoft.Compute/disks/read", "Microsoft.Compute/disks", "2026-03-02", func(r resource) error {
		st, p := diskStore(r, "managed_disk", "block")
		st.Backup, st.BackupNote = cloudstore.No, "no snapshot of this disk in this subscription"
		st.Extra["attached"] = string(yes(p.State == "Attached" || p.State == "Reserved"))
		if len(disks) >= cloudstore.MaxStores {
			return cloudstore.ErrTooMany
		}
		disks = append(disks, st)
		return nil
	})
	byID := map[string]int{}
	for i, d := range disks {
		byID[strings.ToLower(d.ID)] = i
	}
	snapshotErr := l.each(ctx, "Microsoft.Compute/snapshots/read", "Microsoft.Compute/snapshots", "2026-03-02", func(r resource) error {
		st, p := diskStore(r, "disk_snapshot", "copy")
		st.Backup = cloudstore.Yes
		if i, ok := byID[strings.ToLower(p.CreationData.Source)]; ok {
			st.CopyOf = disks[i].ID
			disks[i].Backup, disks[i].BackupNote = cloudstore.Yes, ""
		}
		return l.store(st, found{})
	})
	for _, d := range disks {
		if snapshotErr != nil && d.Backup == cloudstore.No {
			d.Backup, d.BackupNote = cloudstore.Unknown, "snapshots could not be listed"
			d.Miss(reason(snapshotErr))
		}
		if err := l.store(d, found{}); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	return snapshotErr
}

type redisProperties struct {
	PublicNetworkAccess string         `json:"publicNetworkAccess"`
	Host                string         `json:"hostName"`
	SSLPort             int            `json:"sslPort"`
	Version             string         `json:"redisVersion"`
	Configuration       map[string]any `json:"redisConfiguration"`
}

// listRedis reads Azure Cache for Redis with its firewall rules.
func listRedis(ctx context.Context, l *lister) error {
	return l.each(ctx, "Microsoft.Cache/redis/read", "Microsoft.Cache/redis", "2024-11-01", func(r resource) error {
		p, _ := props[redisProperties](r)
		// The reference table names some fields without "properties".
		var top redisProperties
		if len(r.Raw) > 0 {
			_ = json.Unmarshal(r.Raw, &top)
		}
		if p.PublicNetworkAccess == "" {
			p.PublicNetworkAccess = top.PublicNetworkAccess
		}
		if p.Configuration == nil {
			p.Configuration = top.Configuration
		}
		st := base(r, "azure_redis", "cache")
		st.Engine, st.Version = "redis", p.Version
		st.Encrypted, st.Backup = cloudstore.Unknown, cloudstore.Unknown
		if v, _ := p.Configuration["rdb-backup-enabled"].(string); strings.EqualFold(v, "true") {
			st.Backup = cloudstore.Yes
		}
		port := p.SSLPort
		if port == 0 {
			port = 6380
		}
		host(&st, p.Host, port)
		rules := 0
		if p.PublicNetworkAccess != "Disabled" {
			err := l.below(ctx, "Microsoft.Cache/redis/firewallRules/read", r.ID, "/firewallRules", "2024-11-01", func(resource) error { rules++; return nil })
			if err == nil && rules == 0 {
				st.Doubt("public network access is on and no firewall rule limits it")
			}
			if rules > 0 || err != nil {
				l.firewall(ctx, &st, "Microsoft.Cache/redis/firewallRules/read", r.ID, "2024-11-01", p.PublicNetworkAccess)
			}
		}
		return l.store(st, found{})
	})
}

// listManagedRedis reads Azure Managed Redis.
func listManagedRedis(ctx context.Context, l *lister) error {
	return l.apiStore(ctx, "Cache", "redisEnterprise", "2026-09-01", "azure_managed_redis", "cache", func(r resource, st *cloudstore.Store) found {
		p, _ := props[redisProperties](r)
		st.Engine, st.Version = "redis", p.Version
		host(st, p.Host, 10000)
		network(st, p.PublicNetworkAccess)
		return found{}
	})
}
