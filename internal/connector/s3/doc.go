// Package s3 is the connector for AWS S3 and S3-compatible object stores
// (MinIO, Ceph RGW, NetApp StorageGRID and similar).
//
// Every request goes through the netx policy of the source. The SDK never
// consults the default credential chain, shared configuration files, the
// environment or the metadata service unless the operator selected the
// matching credential mode. The connector only reads: listing, HEAD, ranged
// GET, configuration reads and, on AWS, an optional policy simulation.
package s3
