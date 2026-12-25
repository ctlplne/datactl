package mongodb

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Identifiers. A collection has a UUID that survives a rename and is new after
// a drop and create, which is what an inventory wants. Views and some time
// series collections have none and are identified by name. Users and roles are
// identified by the database that holds them and their name, as the server
// does.
//
//	database    mdb:db:<name>
//	collection  mdb:col:<uuid>
//	view        mdb:view:<database>/<name>
//	user        mdb:user:<database>.<name>
//	role        mdb:role:<database>.<name>
//	anonymous   mdb:anonymous
//
// Components are escaped so that "/" and "%" in a name cannot make two
// objects share an ID.
var idEscaper = strings.NewReplacer("%", "%25", "/", "%2F")

func dbID(db string) string     { return "mdb:db:" + idEscaper.Replace(db) }
func collID(uuid string) string { return "mdb:col:" + uuid }
func viewID(db, name string) string {
	return "mdb:view:" + idEscaper.Replace(db) + "/" + idEscaper.Replace(name)
}
func userID(db, name string) string {
	return "mdb:user:" + idEscaper.Replace(db) + "." + idEscaper.Replace(name)
}
func roleID(db, name string) string {
	return "mdb:role:" + idEscaper.Replace(db) + "." + idEscaper.Replace(name)
}

const anonymousID = "mdb:anonymous"

// parseCollectionRef returns the database and collection a Ref names. The path
// is "<database>/<collection>" for every kind.
func parseCollectionRef(path string) (db, coll string, ok bool) {
	db, coll, ok = strings.Cut(path, "/")
	return db, coll, ok && db != "" && coll != ""
}

// cursor marks where a listing stopped. Databases are visited in binary name
// order and collections within a database in binary name order, so "after" is
// a strict key. Done means every collection of Database was listed.
type cursor struct {
	Version  int    `json:"v"`
	Database string `json:"d"`
	After    string `json:"c,omitempty"`
	Done     bool   `json:"done,omitempty"`
}

func (c cursor) String() string {
	if c.Database == "" {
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
	if err := json.Unmarshal([]byte(s), &c); err != nil || c.Version != 1 || c.Database == "" {
		return cursor{}, fmt.Errorf("mongodb: the listing cursor is not recognised; start a new listing")
	}
	return c, nil
}
