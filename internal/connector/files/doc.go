// Package files is the connector for local paths and mounted shares (NFS, SMB,
// NAS volumes).
//
// The walk is built on openat with O_NOFOLLOW at every step, so a symbolic
// link, a rename or a swapped directory can never lead outside the configured
// root: links are recorded and never followed, mount points are not entered
// and every directory handle is checked against the entry that was listed.
// Nothing is created, changed or deleted.
package files
