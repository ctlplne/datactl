// Package cloudstore is what the connectors for cloud accounts share: how a
// data store of a cloud account looks in the inventory, and how many lists of a
// provider are read side by side and resumed.
//
// The inventory is a tree: account, region, service, data store. The service
// node carries the outcome of its list. A list that the provider refused is
// "denied", a list that failed for another reason is "unreadable", and neither
// is ever an empty result: what an earlier scan saw below such a node stays.
package cloudstore
