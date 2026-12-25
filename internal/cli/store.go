package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/backup"
)

// storeFlags say how to reach the object store that a place of the form
// s3://bucket/prefix names. A directory needs none of them.
type storeFlags struct {
	endpoint, region, ca, creds, lock *string
	virtual                           *bool
}

const placeHelp = "a directory, or s3://bucket/prefix"

func addStoreFlags(fs *flag.FlagSet) storeFlags {
	return storeFlags{
		endpoint: fs.String("s3-endpoint", os.Getenv("DATACTL_BACKUP_S3_ENDPOINT"), "address of an S3-compatible store, for example https://store.example.com:9000; empty for AWS (or DATACTL_BACKUP_S3_ENDPOINT)"),
		region:   fs.String("s3-region", os.Getenv("AWS_REGION"), "region of the bucket (or AWS_REGION)"),
		ca:       fs.String("s3-ca", os.Getenv("DATACTL_BACKUP_S3_CA"), "file with the authority that signs the store's certificate (or DATACTL_BACKUP_S3_CA)"),
		creds:    fs.String("s3-credentials", os.Getenv("DATACTL_BACKUP_S3_CREDENTIALS"), "a credentials file, \"instance\" or \"web-identity\"; empty reads AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (or DATACTL_BACKUP_S3_CREDENTIALS)"),
		lock:     fs.String("s3-lock", os.Getenv("DATACTL_BACKUP_S3_LOCK"), "nobody can delete or replace a backup for this long, for example compliance:720h or governance:720h; the bucket needs object lock (or DATACTL_BACKUP_S3_LOCK)"),
		virtual:  fs.Bool("s3-virtual-host", os.Getenv("DATACTL_BACKUP_S3_VIRTUAL_HOST") == "true", "the bucket is part of the host name of --s3-endpoint (or DATACTL_BACKUP_S3_VIRTUAL_HOST=true)"),
	}
}

// open returns the store that a place names.
func (f storeFlags) open(place string) (backup.Store, error) {
	if !backup.IsBucket(place) {
		return backup.Dir{Path: place}, nil
	}
	o := backup.BucketOptions{Endpoint: *f.endpoint, Region: *f.region, VirtualHost: *f.virtual}
	var err error
	if *f.ca != "" {
		if o.CA, err = os.ReadFile(*f.ca); err != nil {
			return nil, err
		}
	}
	if *f.lock != "" {
		mode, long, _ := strings.Cut(*f.lock, ":")
		if o.Lock, err = time.ParseDuration(long); err != nil || o.Lock < time.Hour {
			return nil, fmt.Errorf("--s3-lock %s: write it as compliance:720h or governance:720h, for at least one hour", *f.lock)
		}
		o.LockMode = mode
	}
	if o.Credentials, err = backup.Credentials(*f.creds, *f.region, nil); err != nil {
		return nil, err
	}
	return backup.NewBucket(place, o)
}

// opener opens one backup, again and again: a restore reads it twice.
func (f storeFlags) opener(ctx context.Context, file string) (func() (io.ReadCloser, error), error) {
	if !backup.IsBucket(file) {
		return func() (io.ReadCloser, error) { return os.Open(file) }, nil
	}
	place, name := splitPlace(file)
	if name == "" {
		return nil, errors.New("name one backup: s3://bucket/prefix/datactl-….dbk; \"datactl backup list\" shows them")
	}
	s, err := f.open(place)
	if err != nil {
		return nil, err
	}
	return func() (io.ReadCloser, error) { return s.Open(ctx, name) }, nil
}

// splitPlace separates a backup from where it is kept.
func splitPlace(file string) (place, name string) {
	if !backup.IsBucket(file) {
		return filepath.Dir(file), filepath.Base(file)
	}
	i := strings.LastIndexByte(file, '/')
	return file[:i], file[i+1:]
}
