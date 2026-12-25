package mysql

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Identifiers are built from names. MySQL and MariaDB offer no identifier of a
// table that survives both a rename and an ALTER TABLE: the InnoDB table id
// survives RENAME TABLE but changes with every ALTER that adds or modifies a
// column, and views, MyISAM and Aria tables have none. ALTER is far more
// common than RENAME, so names are used and a rename shows up as one removed
// and one new object. The IDs contain no server identity, so reading a replica
// instead of the primary, or after a failover, gives the same IDs.
//
//	database  my:db:<name>
//	table     my:t:<database>/<table>      (views and partitioned tables too)
//	partition my:p:<database>/<table>/<partition>
//	account   my:u:<user>@<host>           (roles too; MariaDB roles have an empty host)
//	PUBLIC    my:public
//
// Components are escaped so that "/" and "@" in a name cannot make two
// different objects share an ID.
var idEscaper = strings.NewReplacer("%", "%25", "/", "%2F", "@", "%40")
var idUnescaper = strings.NewReplacer("%2F", "/", "%40", "@", "%25", "%")

func dbID(db string) string { return "my:db:" + idEscaper.Replace(db) }
func tableID(db, table string) string {
	return "my:t:" + idEscaper.Replace(db) + "/" + idEscaper.Replace(table)
}
func partitionID(db, table, part string) string {
	return "my:p:" + idEscaper.Replace(db) + "/" + idEscaper.Replace(table) + "/" + idEscaper.Replace(part)
}
func accountID(user, host string) string {
	return "my:u:" + idEscaper.Replace(user) + "@" + idEscaper.Replace(host)
}

const publicID = "my:public"

// parseTableID extracts the database and table of a table or view ID.
func parseTableID(id string) (db, table string, ok bool) {
	rest, found := strings.CutPrefix(id, "my:t:")
	if !found {
		return "", "", false
	}
	a, b, found := strings.Cut(rest, "/")
	if !found || strings.Contains(b, "/") {
		return "", "", false
	}
	return idUnescaper.Replace(a), idUnescaper.Replace(b), true
}

// cursor marks where a listing stopped. Databases are visited in binary name
// order and tables within a database in binary name order, so "after" is a
// strict key. Done means every table of Schema was listed.
type cursor struct {
	Version int    `json:"v"`
	Schema  string `json:"s"`
	Table   string `json:"t,omitempty"`
	Done    bool   `json:"d,omitempty"`
}

func (c cursor) String() string {
	if c.Schema == "" {
		return ""
	}
	c.Version = 1
	b, _ := json.Marshal(c)
	return string(b)
}

func parseCursor(s string) (cursor, error) {
	if s == "" {
		return cursor{}, nil
	}
	var c cursor
	if err := json.Unmarshal([]byte(s), &c); err != nil || c.Version != 1 || c.Schema == "" {
		return cursor{}, fmt.Errorf("mysql: the listing cursor is not recognised; start a new listing")
	}
	return c, nil
}
