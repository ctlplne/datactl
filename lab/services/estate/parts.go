package estate

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// Parts of the estate that another lab tool can run alone: one private
// PostgreSQL cluster and one object store. Each is stopped by the value that
// started it and by nothing else.

// Database is one private PostgreSQL cluster on the loopback address.
type Database struct{ c cluster }

// StartDatabase creates a cluster in dir and starts it. initdb and pg_ctl must
// be on PATH.
func StartDatabase(ctx context.Context, dir string, port int) (*Database, error) {
	c := cluster{Dir: dir, Port: port, User: "lab", Password: randToken(24)}
	if err := c.initdb(ctx); err != nil {
		return nil, err
	}
	if err := c.start(ctx, dir+".log"); err != nil {
		return nil, err
	}
	return &Database{c}, nil
}

// DSN is the address of one database of the cluster for its superuser.
func (d *Database) DSN(db string) string { return d.c.dsn(db) }

// Address is host and port.
func (d *Database) Address() string { return addr(d.c.Port) }

// Stop stops the cluster.
func (d *Database) Stop(ctx context.Context) error { return d.c.stop(ctx) }

// ObjectStore is one MinIO server with its root credential.
type ObjectStore struct {
	m    *minioEstate
	proc Proc
	// Endpoint, RootUser and RootPassword reach the store.
	Endpoint, RootUser, RootPassword string
}

// StartObjectStore starts MinIO, which must be on PATH together with mc, with
// its data in dir/data.
func StartObjectStore(ctx context.Context, dir string, port, console int) (*ObjectStore, error) {
	exe, err := exec.LookPath("minio")
	if err != nil {
		return nil, err
	}
	mc, err := exec.LookPath("mc")
	if err != nil {
		return nil, err
	}
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o750); err != nil {
		return nil, err
	}
	user, password := "root-"+randToken(8), randToken(32)
	endpoint := "http://" + addr(port)
	log := filepath.Join(dir, "minio.log")
	pid, err := startDetached(exe, []string{"server", data, "--address", addr(port), "--console-address", addr(console), "--quiet"},
		[]string{"MINIO_ROOT_USER=" + user, "MINIO_ROOT_PASSWORD=" + password, "MINIO_UPDATE=off", "MINIO_BROWSER=off"}, log)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{MaxIdleConnsPerHost: 32}}
	s := &ObjectStore{Endpoint: endpoint, RootUser: user, RootPassword: password,
		proc: Proc{Name: "minio", Kind: "minio", PID: pid, Marker: data, DataDir: data, Port: port, Log: log},
		m: &minioEstate{mc: mc, endpoint: endpoint, root: user, rootPass: password, cfgDir: filepath.Join(dir, "mc"),
			s3: &s3Client{endpoint: endpoint, access: user, secret: password, hc: hc}}}
	if err := s.m.ready(ctx, 2*time.Minute); err != nil {
		_ = s.Stop(ctx)
		return nil, err
	}
	if err := os.MkdirAll(s.m.cfgDir, 0o700); err != nil {
		_ = s.Stop(ctx)
		return nil, err
	}
	if err := s.Admin(ctx, "alias", "set", "lab", endpoint, user, password); err != nil {
		_ = s.Stop(ctx)
		return nil, err
	}
	return s, nil
}

// PID is the process of the store.
func (s *ObjectStore) PID() int { return s.proc.PID }

// MakeBucket creates a bucket.
func (s *ObjectStore) MakeBucket(ctx context.Context, bucket string) error {
	return s.m.s3.makeBucket(ctx, bucket)
}

// Put writes an object.
func (s *ObjectStore) Put(ctx context.Context, bucket, key, contentType string, body []byte) error {
	return s.m.s3.put(ctx, bucket, key, contentType, "", body)
}

// Rename copies an object to another key and removes the old one.
func (s *ObjectStore) Rename(ctx context.Context, bucket, from, to string) error {
	if err := s.m.s3.copyObject(ctx, bucket, from, to); err != nil {
		return err
	}
	return s.m.s3.remove(ctx, bucket, from)
}

// Delete removes an object.
func (s *ObjectStore) Delete(ctx context.Context, bucket, key string) error {
	return s.m.s3.remove(ctx, bucket, key)
}

// Admin runs one mc command against the store, which it knows as "lab".
func (s *ObjectStore) Admin(ctx context.Context, args ...string) error {
	out, err := s.m.mcRun(ctx, args...)
	if err != nil {
		return &adminError{args: args[:min(3, len(args))], out: lastLines(out, 3), err: err}
	}
	return nil
}

type adminError struct {
	args []string
	out  string
	err  error
}

func (e *adminError) Error() string {
	return "mc " + strconv.Quote(e.args[0]) + " failed: " + e.err.Error() + ": " + e.out
}

// Stop ends the store.
func (s *ObjectStore) Stop(ctx context.Context) error { return s.proc.stopPID(ctx, 15*time.Second) }
