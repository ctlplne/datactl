package snowflake

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	opMembership = "revoke_role"
	opGrant      = "revoke_privilege"

	toUser         = "user"
	toRole         = "role"
	toDatabaseRole = "database_role"
)

// changeRef names one grant. Only this connector reads it.
type changeRef struct {
	V  int    `json:"v"`
	Op string `json:"op"`
	// Grantee: who loses it.
	To       string `json:"to"`
	Grantee  string `json:"grantee"`
	Database string `json:"grantee_db,omitempty"` // of a database role
	// For revoke_role: the role that is taken away.
	Role   string `json:"role,omitempty"`
	RoleDB string `json:"role_db,omitempty"`
	// For revoke_privilege.
	Privilege string   `json:"privilege,omitempty"`
	On        string   `json:"on,omitempty"`
	Names     []string `json:"names,omitempty"`
}

func (r changeRef) String() string {
	r.V = 1
	b, _ := json.Marshal(r)
	return string(b)
}

// The object kinds and privileges that a statement is built for. A word that is
// not in these lists never reaches a statement.
var (
	revocableOn = map[string]int{"DATABASE": 1, "SCHEMA": 2, "TABLE": 3, "VIEW": 3, "MATERIALIZED VIEW": 3, "EXTERNAL TABLE": 3, "DYNAMIC TABLE": 3, "ICEBERG TABLE": 3, "STAGE": 3}
	revocable   = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "USAGE", "READ", "WRITE", "IMPORTED PRIVILEGES"}
)

func parseRef(s string) (changeRef, error) {
	var r changeRef
	bad := fmt.Errorf("%w: this change reference is not one of this connector", connector.ErrImpossible)
	if len(s) > 4000 || json.Unmarshal([]byte(s), &r) != nil || r.V != 1 || r.Grantee == "" {
		return r, bad
	}
	if r.To != toUser && r.To != toRole && r.To != toDatabaseRole || (r.To == toDatabaseRole) != (r.Database != "") {
		return r, bad
	}
	switch r.Op {
	case opMembership:
		if r.Role == "" || r.To == toUser && r.RoleDB != "" || r.To == toDatabaseRole && r.RoleDB == "" {
			return r, bad
		}
	case opGrant:
		if r.To == toUser || !slices.Contains(revocable, r.Privilege) || revocableOn[r.On] != len(r.Names) || slices.Contains(r.Names, "") {
			return r, bad
		}
	default:
		return r, bad
	}
	return r, nil
}

func (r changeRef) granteeSQL() string {
	switch r.To {
	case toUser:
		return "USER " + quote(r.Grantee)
	case toDatabaseRole:
		return "DATABASE ROLE " + qualified(r.Database, r.Grantee)
	}
	return "ROLE " + quote(r.Grantee)
}

func (r changeRef) roleSQL() string {
	if r.RoleDB != "" {
		return "DATABASE ROLE " + qualified(r.RoleDB, r.Role)
	}
	return "ROLE " + quote(r.Role)
}

// revoke never says CASCADE: a revoke that would take grants away from others
// is refused by Snowflake (revoke-privilege, revoke-role).
func (r changeRef) revoke() string {
	if r.Op == opMembership {
		return "REVOKE " + r.roleSQL() + " FROM " + r.granteeSQL()
	}
	return "REVOKE " + r.Privilege + " ON " + r.On + " " + qualified(r.Names...) + " FROM " + r.granteeSQL()
}

func (r changeRef) grant(withOption bool) string {
	if r.Op == opMembership {
		return "GRANT " + r.roleSQL() + " TO " + r.granteeSQL()
	}
	s := "GRANT " + r.Privilege + " ON " + r.On + " " + qualified(r.Names...) + " TO " + r.granteeSQL()
	if withOption {
		s += " WITH GRANT OPTION"
	}
	return s
}

func onWord(grantedOn string) string {
	return strings.ReplaceAll(upperWords(grantedOn), "_", " ")
}
