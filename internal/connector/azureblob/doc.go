// Package azureblob is the connector for Azure Blob Storage, including accounts
// with the hierarchical namespace (Data Lake Storage Gen2).
//
// It speaks the public REST protocols over the netx transport of the source:
// the Blob service, the Data Lake (dfs) endpoint for file and folder ACLs, the
// Microsoft Entra token endpoints and, when the operator configures a
// subscription, the Azure Resource Manager for account settings and role
// assignments. No Azure SDK is linked and nothing is read from the environment,
// shared files or the default credential chain: the operator picks one
// credential mode. The connector only reads.
package azureblob
