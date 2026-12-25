package mongodb

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/ctlplne/datactl/internal/connector"
)

// A database whose collections may not be listed in full is a gap. Without one,
// a grant on a collection that is no longer seen would be taken for removed.
func TestADatabaseThatDoesNotListItsCollectionsIsAGap(t *testing.T) {
	for name, own := range map[string]bool{"refused": false, "only its own": true} {
		s := &session{st: settings{databases: []string{"app", "other"}}, stmt: time.Minute, pace: &pacer{}}
		s.fake = func(_ context.Context, db string, cmd bson.D) (bson.Raw, error) {
			var doc bson.D
			switch cmd[0].Key {
			case "connectionStatus":
				doc = bson.D{{Key: "authInfo", Value: bson.D{{Key: "authenticatedUsers", Value: bson.A{}}, {Key: "authenticatedUserPrivileges", Value: bson.A{}}}}}
			case "listDatabases":
				doc = bson.D{{Key: "databases", Value: bson.A{bson.D{{Key: "name", Value: "app"}}, bson.D{{Key: "name", Value: "other"}}}}}
			case "usersInfo":
				doc = bson.D{{Key: "users", Value: bson.A{}}}
			case "rolesInfo":
				doc = bson.D{{Key: "roles", Value: bson.A{}}}
			case "listCollections":
				if db == "app" && (!own || len(cmd) == 1) {
					return nil, classify(mongo.CommandError{Code: codeUnauthorized, Message: "not authorized"})
				}
				doc = bson.D{{Key: "cursor", Value: bson.D{{Key: "firstBatch", Value: bson.A{}}}}}
			case "hello":
				doc = bson.D{{Key: "isWritablePrimary", Value: true}}
			default:
				return nil, errors.New("unexpected " + cmd[0].Key)
			}
			b, _ := bson.Marshal(doc)
			return b, nil
		}
		var gaps []string
		err := s.ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
			if a.Gap != nil {
				gaps = append(gaps, a.Gap.Object)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(gaps, []string{dbID("app")}) {
			t.Errorf("%s: gaps %q", name, gaps)
		}
	}
}
