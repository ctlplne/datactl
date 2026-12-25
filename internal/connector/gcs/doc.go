// Package gcs is the connector for Google Cloud Storage.
//
// It speaks the public JSON API over the netx transport of the source, with no
// Google client library and no gRPC. Credentials are exactly one of a service
// account key, workload identity federation (an external account file) or the
// metadata server; nothing is read from the environment, from application
// default credentials files or from the gcloud configuration. The connector
// only reads.
package gcs
