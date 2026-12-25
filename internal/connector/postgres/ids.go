package postgres

import (
	"fmt"
	"strconv"
	"strings"
)

// Identifiers are built from the cluster identity and catalog OIDs, never from
// names, so that a rename keeps the identity of the object. The current name
// is in Ref.Path.
//
//	database  pg:<sys>:<dboid>
//	schema    pg:<sys>:<dboid>:n<oid>
//	relation  pg:<sys>:<dboid>:r<oid>
//	role      pg:<sys>:role:<oid>
//	PUBLIC    pg:<sys>:public
func dbID(sys string, db uint32) string        { return fmt.Sprintf("pg:%s:%d", sys, db) }
func schemaID(sys string, db, n uint32) string { return fmt.Sprintf("pg:%s:%d:n%d", sys, db, n) }
func relID(sys string, db, r uint32) string    { return fmt.Sprintf("pg:%s:%d:r%d", sys, db, r) }
func roleID(sys string, r uint32) string       { return fmt.Sprintf("pg:%s:role:%d", sys, r) }
func publicID(sys string) string               { return "pg:" + sys + ":public" }

// parseRelID extracts the database and relation OIDs from a relation ID.
func parseRelID(id string) (db, rel uint32, ok bool) {
	parts := strings.Split(id, ":")
	if len(parts) != 4 || parts[0] != "pg" || !strings.HasPrefix(parts[3], "r") {
		return 0, 0, false
	}
	d, err1 := strconv.ParseUint(parts[2], 10, 32)
	r, err2 := strconv.ParseUint(parts[3][1:], 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uint32(d), uint32(r), true
}

// cursor marks where a listing stopped: databases are visited in OID order and
// relations within a database in OID order, so that "after" is a strict key.
type cursor struct {
	DB  uint32 // database OID being listed; 0 means the first
	Rel uint32 // last relation OID completed in that database
}

func (c cursor) String() string {
	if c.DB == 0 {
		return ""
	}
	return fmt.Sprintf("v1:%d:%d", c.DB, c.Rel)
}

func parseCursor(s string) (cursor, error) {
	if s == "" {
		return cursor{}, nil
	}
	var c cursor
	var v string
	if _, err := fmt.Sscanf(strings.ReplaceAll(s, ":", " "), "%s %d %d", &v, &c.DB, &c.Rel); err != nil || v != "v1" {
		return cursor{}, fmt.Errorf("postgres: cursor %q is not recognised; start a new listing", s)
	}
	return c, nil
}
