package files

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "files"

const (
	defaultMaxDepth = 128
	defaultPage     = 1000
	defaultEntryRPS = 50_000
	defaultChunk    = 50_000
)

// ErrChanged means the file is no longer the revision that was listed, or it
// changed while it was being read.
var ErrChanged = errors.New("files: file changed since it was listed or while it was read")

// Register adds the connector to the connector registry.
func Register() { connector.Register(New()) }

// New returns the connector.
func New() connector.Connector { return &conn{} }

type conn struct{}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Local paths and mounted shares",
	Family:  "file",
	Summary: "Files and folders under explicit root paths on this host, including NFS, SMB and NAS mounts, with owners, mode bits, ACLs and who can reach each file.",
	Settings: []connector.Setting{
		{Key: "roots", Host: connector.HostFolders, Title: "Root paths", Required: true, Help: "Absolute paths on the server, one per line. Roots must not contain each other. The operator of the server can limit which folders sources may read.", Example: "/srv/shares/finance\n/mnt/nas/hr"},
		{Key: "cross_devices", Title: "Enter other file systems", Help: "false skips mount points below a root and reports them as excluded. true walks into them.", Options: []string{"true", "false"}, Default: "false"},
		{Key: "max_depth", Title: "Maximum depth", Help: "Directories deeper than this are reported and not entered.", Default: "128"},
		{Key: "read_xattrs", Title: "Read extended attributes", Help: "Records attribute names and well-known labels such as the macOS download quarantine flag.", Options: []string{"true", "false"}, Default: "true"},
		{Key: "read_acls", Title: "Read ACLs", Options: []string{"true", "false"}, Default: "true"},
		{Key: "checkpoint_every", Title: "Checkpoint interval", Help: "Entries between resume points.", Default: "1000"},
		{Key: "directory_chunk", Title: "Directory chunk size", Help: "Most names of one directory held in memory at once. Larger directories are read in several passes.", Default: "50000"},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "Read and search (r-x) on every directory in scope, for example with group membership or a POSIX ACL such as setfacl -R -m u:datactl:rX /srv/shares/finance", Why: "List names and read metadata.", Revoke: "setfacl -R -x u:datactl /srv/shares/finance"},
		{Operation: "sample", Grant: "Read (r) on the files whose content should be inspected", Why: "Read bounded ranges for classification.", Optional: true},
		{Operation: "permissions", Grant: "None beyond discover. Mode bits and ACLs are visible to anyone who can search the directory.", Why: "Read who can reach each file.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Regular files and directories. Symbolic links, sockets, FIFOs and devices are recorded and not read."},
		{Name: "sample", Support: "yes", Limits: "Reads the first MaxBytes of a regular file and stops with an error if the file changes."},
		{Name: "full_read", Support: "yes"},
		{Name: "permissions", Support: "partial", Limits: "Mode bits, POSIX ACLs (Linux) and macOS ACLs. NFSv4 and SMB ACLs are detected and not decoded. Superuser and capability overrides are not listed. Group membership is complete for local groups on Linux and partial on macOS."},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "partial", Limits: "Extended attributes whose name contains label or classification are recorded as attributes, not as provider labels."},
		{Name: "delta", Support: "no", Limits: "Scans list again; resume points make interrupted listings cheap to continue."},
	},
	Notes: []string{
		"Scope patterns match absolute paths without the leading slash, for example srv/shares/finance/**.",
		"Device numbers can change when a volume is remounted or after a reboot; the stable ID then changes and the next listing reports the files as new.",
		"On macOS the process needs Full Disk Access for protected folders such as Desktop and Documents; without it those files are reported as denied.",
	},
}

type settings struct {
	roots        []string
	crossDevices bool
	maxDepth     int
	xattrs       bool
	acls         bool
	page         int
	chunk        int
}

func parseSettings(cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := &settings{crossDevices: g("cross_devices") == "true", xattrs: g("read_xattrs") != "false", acls: g("read_acls") != "false"}
	for _, line := range strings.Split(g("roots"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !filepath.IsAbs(line) || strings.ContainsRune(line, 0) {
			return nil, fmt.Errorf("root %q must be an absolute path", line)
		}
		s.roots = append(s.roots, filepath.Clean(line))
	}
	if len(s.roots) == 0 {
		return nil, errors.New("roots must name at least one absolute path")
	}
	for i, a := range s.roots {
		for j, b := range s.roots {
			if i != j && (a == b || strings.HasPrefix(b, strings.TrimSuffix(a, "/")+"/")) {
				return nil, fmt.Errorf("root %q is inside root %q; list only the outer path", b, a)
			}
		}
	}
	var err error
	if s.maxDepth, err = num(g("max_depth"), defaultMaxDepth, 1, 4096); err != nil {
		return nil, fmt.Errorf("max_depth: %w", err)
	}
	if s.page, err = num(g("checkpoint_every"), defaultPage, 1, 1_000_000); err != nil {
		return nil, fmt.Errorf("checkpoint_every: %w", err)
	}
	if s.chunk, err = num(g("directory_chunk"), defaultChunk, 100, 10_000_000); err != nil {
		return nil, fmt.Errorf("directory_chunk: %w", err)
	}
	return s, nil
}

func num(v string, def, lo, hi int) (int, error) {
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("must be a number from %d to %d", lo, hi)
	}
	return n, nil
}

// Endpoints is empty: the connector makes no network connection of its own.
// Network shares are reached by the operating system through the mount.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	_, err := parseSettings(cfg)
	return nil, err
}

func (*conn) Open(_ context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	rps := cfg.Budget.RequestsPerSecond
	if rps <= 0 {
		rps = defaultEntryRPS
	}
	own := map[inoKey]bool{}
	for _, p := range cfg.Own {
		if st, err := statPath(p); err == nil {
			own[inoKey{st.dev, st.ino}] = true
		}
	}
	return &session{cfg: cfg, set: set, own: own, dir: newDirectory(), entries: newLimiter(rps), bytes: cfg.Budget.BytesPerSecond}, nil
}

type limiter struct {
	interval time.Duration
	next     time.Time
}

func newLimiter(perSecond float64) *limiter {
	return &limiter{interval: time.Duration(float64(time.Second) / perSecond)}
}

// wait paces callers. A session is used by one goroutine.
func (l *limiter) wait(ctx context.Context) error {
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	at := l.next
	l.next = at.Add(l.interval)
	if d := time.Until(at); d > time.Millisecond {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}

func contains(l []string, v string) bool { return slices.Contains(l, v) }
