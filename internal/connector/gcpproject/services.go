package gcpproject

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

type service struct {
	name string
	list func(context.Context, *lister) error
}

var services []service

func init() {
	services = []service{
		{"storage", listBuckets}, {"cloudsql", listSQL}, {"bigquery", listDatasets}, {"spanner", listSpanner}, {"firestore", listFirestore},
		{"bigtable", listBigtable}, {"pubsub", listPubSub}, {"filestore", listFilestore}, {"disks", listDisks}, {"vertex", listVertex}, {"redis", listRedis}, {"rediscluster", listRedisClusters}, {"valkey", listValkey}, {"alloydb", listAlloyDB},
	}
}

// segment is one part of an address that an answer may give.
var segment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+%-]{0,1000}$`)

func unreadable(permission string) error {
	return &apiError{permission: permission, code: "the answer could not be read", state: "unreadable"}
}

// each lists the entries of one kind and decodes them.
func each[T any](ctx context.Context, l *lister, permission, host, path string, query url.Values, field string, fn func(T) error) error {
	return l.s.list(ctx, permission, host, path, query, field, func(raw json.RawMessage) error {
		var v T
		if json.Unmarshal(raw, &v) != nil {
			return unreadable(permission)
		}
		return fn(v)
	})
}

func short(name string) string { return name[strings.LastIndexByte(name, '/')+1:] }

func reason(err error) string {
	if e, ok := err.(*apiError); ok { //nolint:errorlint // returned as it is
		if e.state == "denied" {
			return "denied: " + e.permission
		}
		return "not read: " + e.permission + " (" + e.code + ")"
	}
	return "not read"
}

func store(id, kind, category, name, location string) cloudstore.Store {
	return cloudstore.Store{ID: id, Type: kind, Category: category, Name: name, Region: strings.ToLower(location), Public: cloudstore.No, Backup: cloudstore.Unknown, Extra: map[string]string{}}
}

func anyone(member string) bool { return member == "allUsers" || member == "allAuthenticatedUsers" }

// open records what a policy of the store says about anyone.
func open(st *cloudstore.Store, bindings []binding) {
	for _, b := range bindings {
		if !slices.ContainsFunc(b.Members, anyone) {
			continue
		}
		if b.Condition != nil {
			st.Doubt("the IAM policy gives " + b.Role + " to anyone under a condition")
		} else {
			st.Expose("the IAM policy gives " + b.Role + " to anyone")
		}
	}
}

// postPolicy reads a policy with the POST form of getIamPolicy.
func (l *lister) postPolicy(ctx context.Context, permission, host, resource string) (iamPolicy, error) {
	var p iamPolicy
	body, _ := json.Marshal(map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}})
	err := l.s.read(ctx, permission, http.MethodPost, host, resource+":getIamPolicy", nil, body, &p)
	return p, err
}

// policyOf reads the IAM policy of one store.
func (l *lister) policyOf(ctx context.Context, st *cloudstore.Store, permission, host, path, versionParam string) found {
	var p iamPolicy
	if err := l.s.read(ctx, permission, "GET", host, path, url.Values{versionParam: {"3"}}, nil, &p); err != nil {
		st.Miss(reason(err))
		st.Doubt("its IAM policy could not be read")
		return found{unread: true}
	}
	open(st, p.Bindings)
	return found{bindings: p.Bindings}
}

type labelled struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
}

func listBuckets(ctx context.Context, l *lister) error {
	type bucket struct {
		labelled
		Location string `json:"location"`
		IAM      struct {
			PublicAccessPrevention string `json:"publicAccessPrevention"`
			Uniform                struct {
				Enabled bool `json:"enabled"`
			} `json:"uniformBucketLevelAccess"`
		} `json:"iamConfiguration"`
		Encryption struct {
			Key string `json:"defaultKmsKeyName"`
		} `json:"encryption"`
		Versioning struct {
			Enabled bool `json:"enabled"`
		} `json:"versioning"`
	}
	return each(ctx, l, "storage.buckets.list", hostStorage, "/storage/v1/b", url.Values{"project": {l.project}, "returnPartialSuccess": {"true"}}, "items", func(b bucket) error {
		if !segment.MatchString(b.Name) {
			return unreadable("storage.buckets.list")
		}
		st := store("//storage.googleapis.com/"+b.Name, "gcs_bucket", "object", b.Name, b.Location)
		st.Tags, st.Key = b.Labels, b.Encryption.Key
		if b.Versioning.Enabled {
			st.Extra["versioning"] = "yes"
		}
		f := l.policyOf(ctx, &st, "storage.buckets.getIamPolicy", hostStorage, "/storage/v1/b/"+url.PathEscape(b.Name)+"/iam", "optionsRequestedPolicyVersion")
		if b.IAM.PublicAccessPrevention == "enforced" {
			// Public access prevention overrides what the policy says.
			st.Public, st.PublicReasons = cloudstore.No, nil
		} else if !b.IAM.Uniform.Enabled {
			st.Doubt("access control lists of the bucket and its objects apply and are not read")
		}
		return l.store(st, f)
	})
}

func listSQL(ctx context.Context, l *lister) error {
	type instance struct {
		Name     string `json:"name"`
		Region   string `json:"region"`
		Version  string `json:"databaseVersion"`
		SelfKind string `json:"instanceType"`
		IPs      []struct {
			Type    string `json:"type"`
			Address string `json:"ipAddress"`
		} `json:"ipAddresses"`
		Settings struct {
			IP struct {
				IPv4     bool `json:"ipv4Enabled"`
				Networks []struct {
					Value string `json:"value"`
				} `json:"authorizedNetworks"`
			} `json:"ipConfiguration"`
			Backup struct {
				Enabled bool `json:"enabled"`
			} `json:"backupConfiguration"`
			DiskGB string            `json:"dataDiskSizeGb"`
			Labels map[string]string `json:"userLabels"`
		} `json:"settings"`
		Key struct {
			Name string `json:"kmsKeyName"`
		} `json:"diskEncryptionConfiguration"`
	}
	return each(ctx, l, "cloudsql.instances.list", hostSQL, "/v1/projects/"+l.project+"/instances", nil, "items", func(x instance) error {
		st := store("//sqladmin.googleapis.com/projects/"+l.project+"/instances/"+x.Name, "cloudsql_instance", "relational", x.Name, x.Region)
		engine, version, _ := strings.Cut(x.Version, "_")
		st.Engine, st.Version, st.Key, st.Tags = strings.ToLower(engine), strings.ReplaceAll(version, "_", "."), x.Key.Name, x.Settings.Labels
		if gb, err := strconv.ParseInt(x.Settings.DiskGB, 10, 64); err == nil {
			st.Size = gb << 30
		}
		st.Backup = cloudstore.No
		if x.Settings.Backup.Enabled {
			st.Backup = cloudstore.Yes
		}
		port := map[string]int{"postgres": 5432, "mysql": 3306, "sqlserver": 1433}[st.Engine]
		for _, ip := range x.IPs {
			st.Endpoints = append(st.Endpoints, cloudstore.Endpoint{Host: ip.Address, Port: port})
		}
		if x.Settings.IP.IPv4 {
			for _, n := range x.Settings.IP.Networks {
				p, err := netip.ParsePrefix(n.Value)
				if err != nil {
					if _, err := netip.ParseAddr(n.Value); err != nil {
						st.Doubt("an authorized network could not be read")
					}
					continue
				}
				if p.Bits() <= 8 && !p.Addr().IsPrivate() || p.Bits() == 0 {
					st.Expose("a public address that accepts " + p.String())
				}
			}
		}
		return l.store(st, found{})
	})
}

func listDatasets(ctx context.Context, l *lister) error {
	type entry struct {
		Reference struct {
			Dataset string `json:"datasetId"`
		} `json:"datasetReference"`
		Location string `json:"location"`
	}
	type dataset struct {
		Labels map[string]string `json:"labels"`
		Access []struct {
			Role         string `json:"role"`
			User         string `json:"userByEmail"`
			Group        string `json:"groupByEmail"`
			Domain       string `json:"domain"`
			SpecialGroup string `json:"specialGroup"`
			IAMMember    string `json:"iamMember"`
			Condition    *struct {
				Title      string `json:"title"`
				Expression string `json:"expression"`
			} `json:"condition"`
		} `json:"access"`
		Encryption struct {
			Key string `json:"kmsKeyName"`
		} `json:"defaultEncryptionConfiguration"`
	}
	base := "/bigquery/v2/projects/" + l.project + "/datasets"
	return each(ctx, l, "bigquery.datasets.get", hostBigQuery, base, url.Values{"all": {"true"}}, "datasets", func(e entry) error {
		name := e.Reference.Dataset
		if !segment.MatchString(name) {
			return unreadable("bigquery.datasets.get")
		}
		st := store("//bigquery.googleapis.com/projects/"+l.project+"/datasets/"+name, "bigquery_dataset", "analytics", name, e.Location)
		f := found{}
		var d dataset
		if err := l.s.read(ctx, "bigquery.datasets.get", "GET", hostBigQuery, base+"/"+url.PathEscape(name), url.Values{"accessPolicyVersion": {"3"}}, nil, &d); err != nil {
			st.Miss(reason(err))
			st.Doubt("its access list could not be read")
			f.unread = true
		} else {
			st.Tags, st.Key = d.Labels, d.Encryption.Key
			// The access list of a dataset in the form of bindings. The basic
			// roles of datasets have their IAM names.
			basic := map[string]string{"READER": "roles/bigquery.dataViewer", "WRITER": "roles/bigquery.dataEditor", "OWNER": "roles/bigquery.dataOwner"}
			for _, a := range d.Access {
				var member string
				switch {
				case a.IAMMember != "":
					member = a.IAMMember
				case a.User != "":
					member = "user:" + a.User
					if strings.HasSuffix(a.User, ".gserviceaccount.com") {
						member = "serviceAccount:" + a.User
					}
				case a.Group != "":
					member = "group:" + a.Group
				case a.Domain != "":
					member = "domain:" + a.Domain
				case a.SpecialGroup == "allAuthenticatedUsers" || a.SpecialGroup == "allUsers":
					member = a.SpecialGroup
				case a.SpecialGroup != "":
					member = a.SpecialGroup + ":" + l.project
				default:
					continue // a view, routine or dataset that may read it
				}
				role := a.Role
				if r, ok := basic[role]; ok {
					role = r
				}
				f.bindings = append(f.bindings, binding{Role: role, Members: []string{member}, Condition: a.Condition})
			}
			open(&st, f.bindings)
		}
		return l.store(st, f)
	})
}

func listSpanner(ctx context.Context, l *lister) error {
	base := "/v1/projects/" + l.project + "/instances"
	return each(ctx, l, "spanner.instances.list", hostSpanner, base, nil, "instances", func(i labelled) error {
		id := short(i.Name)
		if !segment.MatchString(id) {
			return unreadable("spanner.instances.list")
		}
		type database struct {
			Name       string `json:"name"`
			Encryption struct {
				Key string `json:"kmsKeyName"`
			} `json:"encryptionConfig"`
		}
		// What is granted on the instance holds for its databases.
		instance, instanceErr := l.postPolicy(ctx, "spanner.instances.getIamPolicy", hostSpanner, base+"/"+url.PathEscape(id))
		return each(ctx, l, "spanner.databases.list", hostSpanner, base+"/"+url.PathEscape(id)+"/databases", nil, "databases", func(d database) error {
			name := short(d.Name)
			if !segment.MatchString(name) {
				return unreadable("spanner.databases.list")
			}
			st := store("//spanner.googleapis.com/"+d.Name, "spanner_database", "relational", id+"/"+name, "")
			st.Engine, st.Key, st.Tags = "spanner", d.Encryption.Key, i.Labels
			own, err := l.postPolicy(ctx, "spanner.databases.getIamPolicy", hostSpanner, base+"/"+url.PathEscape(id)+"/databases/"+url.PathEscape(name))
			f := found{bindings: append(slices.Clone(instance.Bindings), own.Bindings...)}
			for _, e := range []error{instanceErr, err} {
				if e != nil {
					st.Miss(reason(e))
					f.unread = true
				}
			}
			open(&st, f.bindings)
			if f.unread {
				st.Doubt("its IAM policy could not be read")
			}
			return l.store(st, f)
		})
	})
}

func listFirestore(ctx context.Context, l *lister) error {
	type database struct {
		Name     string `json:"name"`
		Location string `json:"locationId"`
		Type     string `json:"type"`
		PITR     string `json:"pointInTimeRecoveryEnablement"`
		CMEK     struct {
			Key string `json:"kmsKeyName"`
		} `json:"cmekConfig"`
	}
	return each(ctx, l, "datastore.databases.list", hostFirestore, "/v1/projects/"+l.project+"/databases", nil, "databases", func(d database) error {
		st := store("//firestore.googleapis.com/"+d.Name, "firestore_database", "nosql", short(d.Name), d.Location)
		st.Engine, st.Key = "firestore", d.CMEK.Key
		if d.PITR == "POINT_IN_TIME_RECOVERY_ENABLED" {
			st.Backup = cloudstore.Yes
		}
		return l.store(st, found{})
	})
}

func listBigtable(ctx context.Context, l *lister) error {
	return each(ctx, l, "bigtable.instances.list", hostBigtable, "/v2/projects/"+l.project+"/instances", nil, "instances", func(i labelled) error {
		name := short(i.Name)
		if !segment.MatchString(name) {
			return unreadable("bigtable.instances.list")
		}
		st := store("//bigtableadmin.googleapis.com/"+i.Name, "bigtable_instance", "nosql", name, "")
		st.Engine, st.Tags = "bigtable", i.Labels
		p, err := l.postPolicy(ctx, "bigtable.instances.getIamPolicy", hostBigtable, "/v2/projects/"+l.project+"/instances/"+url.PathEscape(name))
		f := found{bindings: p.Bindings}
		if err != nil {
			st.Miss(reason(err))
			st.Doubt("its IAM policy could not be read")
			f.unread = true
		}
		open(&st, f.bindings)
		return l.store(st, f)
	})
}

func listPubSub(ctx context.Context, l *lister) error {
	type topic struct {
		labelled
		Key string `json:"kmsKeyName"`
	}
	err := each(ctx, l, "pubsub.topics.list", hostPubSub, "/v1/projects/"+l.project+"/topics", nil, "topics", func(t topic) error {
		name := short(t.Name)
		if !segment.MatchString(name) {
			return unreadable("pubsub.topics.list")
		}
		st := store("//pubsub.googleapis.com/"+t.Name, "pubsub_topic", "stream", name, "")
		st.Key, st.Tags = t.Key, t.Labels
		f := l.policyOf(ctx, &st, "pubsub.topics.getIamPolicy", hostPubSub, "/v1/projects/"+l.project+"/topics/"+url.PathEscape(name)+":getIamPolicy", "options.requestedPolicyVersion")
		return l.store(st, f)
	})
	if err != nil {
		return err
	}
	type subscription struct {
		labelled
		Topic string `json:"topic"`
	}
	return each(ctx, l, "pubsub.subscriptions.list", hostPubSub, "/v1/projects/"+l.project+"/subscriptions", nil, "subscriptions", func(s subscription) error {
		st := store("//pubsub.googleapis.com/"+s.Name, "pubsub_subscription", "queue", short(s.Name), "")
		st.Tags = s.Labels
		st.Extra["reads_from"] = s.Topic
		return l.store(st, found{})
	})
}

func listFilestore(ctx context.Context, l *lister) error {
	return each(ctx, l, "file.instances.list", hostFilestore, "/v1/projects/"+l.project+"/locations/-/instances", nil, "instances", func(i labelled) error {
		// projects/P/locations/L/instances/I
		parts := strings.Split(i.Name, "/")
		location := ""
		if len(parts) == 6 {
			location = parts[3]
		}
		st := store("//file.googleapis.com/"+i.Name, "filestore_instance", "file", short(i.Name), location)
		st.Engine, st.Tags = "nfs", i.Labels
		return l.store(st, found{})
	})
}

type disk struct {
	labelled
	Size    string   `json:"sizeGb"`
	Users   []string `json:"users"`
	Source  string   `json:"sourceDisk"`
	Storage []string `json:"storageLocations"`
}

// computeName is the last part of the address of a Compute resource.
func computeStore(project, kind, category, typ, zone string, d disk) cloudstore.Store {
	st := store("//compute.googleapis.com/projects/"+project+"/"+typ+"/"+d.Name, kind, category, d.Name, zone)
	st.Tags = d.Labels
	if gb, err := strconv.ParseInt(d.Size, 10, 64); err == nil {
		st.Size = gb << 30
	}
	return st
}

// listDisks reads disks of all zones and regions and the snapshots.
func listDisks(ctx context.Context, l *lister) error {
	var disks []cloudstore.Store
	sources := map[string]int{} // the path of a disk below the project
	err := l.s.listScoped(ctx, "compute.disks.list", "/compute/v1/projects/"+l.project+"/aggregated/disks", "disks", func(scope string, raw json.RawMessage) error {
		var d disk
		if json.Unmarshal(raw, &d) != nil {
			return unreadable("compute.disks.list")
		}
		if len(disks) >= cloudstore.MaxStores {
			return cloudstore.ErrTooMany
		}
		st := computeStore(l.project, "persistent_disk", "block", scope+"/disks", short(scope), d)
		st.Backup, st.BackupNote = cloudstore.No, "no snapshot of this disk in this project"
		st.Extra["attached"] = "no"
		if len(d.Users) > 0 {
			st.Extra["attached"] = "yes"
		}
		sources[scope+"/disks/"+d.Name] = len(disks)
		disks = append(disks, st)
		return nil
	})
	snapshotErr := each(ctx, l, "compute.snapshots.list", hostCompute, "/compute/v1/projects/"+l.project+"/global/snapshots", nil, "items", func(d disk) error {
		if !segment.MatchString(d.Name) {
			return unreadable("compute.snapshots.list")
		}
		st := computeStore(l.project, "disk_snapshot", "copy", "global/snapshots", strings.Join(d.Storage, " "), d)
		st.Backup = cloudstore.Yes
		if _, path, ok := strings.Cut(d.Source, "/projects/"+l.project+"/"); ok {
			if i, ok := sources[path]; ok {
				st.CopyOf = disks[i].ID
				disks[i].Backup, disks[i].BackupNote = cloudstore.Yes, ""
			}
		}
		f := l.policyOf(ctx, &st, "compute.snapshots.getIamPolicy", hostCompute, "/compute/v1/projects/"+l.project+"/global/snapshots/"+url.PathEscape(d.Name)+"/getIamPolicy", "optionsRequestedPolicyVersion")
		return l.store(st, f)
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

// listVertex reads datasets in the named regions. Without a region nothing is
// read, which is not the same as nothing being there.
func listVertex(ctx context.Context, l *lister) error {
	if len(l.s.set.vertexRegions) == 0 {
		return errNoRegion
	}
	var later error
	for _, region := range l.s.set.vertexRegions {
		type dataset struct {
			labelled
			Display string `json:"displayName"`
		}
		err := each(ctx, l, "aiplatform.datasets.list", region+vertexSuffix, "/v1/projects/"+l.project+"/locations/"+region+"/datasets", nil, "datasets", func(d dataset) error {
			name := d.Display
			if name == "" {
				name = short(d.Name)
			}
			st := store("//aiplatform.googleapis.com/"+d.Name, "vertex_dataset", "ai", name, region)
			st.Tags = d.Labels
			return l.store(st, found{})
		})
		if err != nil {
			later = err
		}
	}
	return later
}

// Memorystore has no public addresses: its instances are reached through a
// private network.
func listRedis(ctx context.Context, l *lister) error {
	type instance struct {
		Name        string            `json:"name"`
		Labels      map[string]string `json:"labels"`
		Host        string            `json:"host"`
		Port        int               `json:"port"`
		Version     string            `json:"redisVersion"`
		Key         string            `json:"customerManagedKey"`
		Persistence struct {
			Mode string `json:"persistenceMode"`
		} `json:"persistenceConfig"`
	}
	return each(ctx, l, "redis.instances.list", hostRedis, "/v1/projects/"+l.project+"/locations/-/instances", nil, "instances", func(i instance) error {
		st := store("//redis.googleapis.com/"+i.Name, "memorystore_redis", "cache", short(i.Name), location(i.Name))
		st.Engine, st.Version, st.Key, st.Tags = "redis", strings.ReplaceAll(strings.TrimPrefix(i.Version, "REDIS_"), "_", "."), i.Key, i.Labels
		if i.Persistence.Mode == "RDB" {
			st.Backup = cloudstore.Yes
		}
		if i.Host != "" {
			st.Endpoints = append(st.Endpoints, cloudstore.Endpoint{Host: i.Host, Port: i.Port})
		}
		return l.store(st, found{})
	})
}

// location reads the place from "projects/p/locations/l/…".
func location(name string) string {
	parts := strings.Split(name, "/")
	if len(parts) > 3 && parts[2] == "locations" {
		return parts[3]
	}
	return ""
}

type cluster struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	Key    string            `json:"kmsKey"`
	Engine string            `json:"engineVersion"`
	Backup *struct {
		Fixed map[string]any `json:"fixedFrequencySchedule"`
	} `json:"automatedBackupConfig"`
}

func (l *lister) valkeyLike(ctx context.Context, permission, host, typ, kind, engine, field string) error {
	return each(ctx, l, permission, host, "/v1/projects/"+l.project+"/locations/-/"+typ, nil, field, func(c cluster) error {
		st := store("//"+host+"/"+c.Name, kind, "cache", short(c.Name), location(c.Name))
		st.Engine, st.Version, st.Key, st.Tags = engine, c.Engine, c.Key, c.Labels
		if c.Backup != nil && c.Backup.Fixed != nil {
			st.Backup = cloudstore.Yes
		}
		return l.store(st, found{})
	})
}

func listRedisClusters(ctx context.Context, l *lister) error {
	return l.valkeyLike(ctx, "redis.clusters.list", hostRedis, "clusters", "memorystore_redis_cluster", "redis", "clusters")
}

func listValkey(ctx context.Context, l *lister) error {
	return l.valkeyLike(ctx, "memorystore.instances.list", hostValkey, "instances", "memorystore_valkey", "valkey", "instances")
}

// listAlloyDB reads the clusters, which hold the data, with the addresses of
// their instances.
func listAlloyDB(ctx context.Context, l *lister) error {
	type instance struct {
		Name    string `json:"name"`
		IP      string `json:"ipAddress"`
		Public  string `json:"publicIpAddress"`
		Network struct {
			Enabled  bool `json:"enablePublicIp"`
			Networks []struct {
				CIDR string `json:"cidrRange"`
			} `json:"authorizedExternalNetworks"`
		} `json:"networkConfig"`
	}
	instances := map[string][]instance{} // by cluster name
	err := each(ctx, l, "alloydb.instances.list", hostAlloyDB, "/v1/projects/"+l.project+"/locations/-/clusters/-/instances", nil, "instances", func(i instance) error {
		c, _, _ := strings.Cut(i.Name, "/instances/")
		instances[c] = append(instances[c], i)
		return nil
	})
	type database struct {
		Name      string            `json:"name"`
		Labels    map[string]string `json:"labels"`
		Version   string            `json:"databaseVersion"`
		Automated *struct {
			Enabled bool `json:"enabled"`
		} `json:"automatedBackupPolicy"`
		Continuous *struct {
			Enabled bool `json:"enabled"`
		} `json:"continuousBackupConfig"`
		Encryption struct {
			Key string `json:"kmsKeyName"`
		} `json:"encryptionConfig"`
	}
	clusterErr := each(ctx, l, "alloydb.clusters.list", hostAlloyDB, "/v1/projects/"+l.project+"/locations/-/clusters", nil, "clusters", func(c database) error {
		st := store("//alloydb.googleapis.com/"+c.Name, "alloydb_cluster", "relational", short(c.Name), location(c.Name))
		st.Engine, st.Version, st.Key, st.Tags = "postgres", strings.TrimPrefix(c.Version, "POSTGRES_"), c.Encryption.Key, c.Labels
		if c.Automated != nil && c.Automated.Enabled || c.Continuous != nil && c.Continuous.Enabled {
			st.Backup = cloudstore.Yes
		}
		for _, i := range instances[c.Name] {
			for _, a := range []string{i.IP, i.Public} {
				if a != "" {
					st.Endpoints = append(st.Endpoints, cloudstore.Endpoint{Host: a, Port: 5432})
				}
			}
			if !i.Network.Enabled {
				continue
			}
			for _, n := range i.Network.Networks {
				if p, err := netip.ParsePrefix(n.CIDR); err == nil && (p.Bits() == 0 || p.Bits() <= 8 && !p.Addr().IsPrivate()) {
					st.Expose("a public address that accepts " + p.String())
				}
			}
		}
		if err != nil {
			st.Miss(reason(err))
			st.Doubt("its instances could not be listed")
		}
		return l.store(st, found{})
	})
	if err != nil {
		return err
	}
	return clusterErr
}
