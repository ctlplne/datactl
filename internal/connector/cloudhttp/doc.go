// Package cloudhttp is the HTTP plumbing that the Azure Blob Storage and Google
// Cloud Storage connectors share: a budgeted transport, retries that honour
// Retry-After, token caching and the OAuth requests of both clouds.
//
// Every request goes through the netx transport of the source. Error values
// never carry a query string, because a SAS token or a signed URL lives there.
package cloudhttp
