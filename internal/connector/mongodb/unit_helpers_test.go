package mongodb

import (
	"net"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

type netSRV = net.SRV

const ms = time.Millisecond

func mustNow() time.Time { return time.Now() }

func mustTime() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

func bsonValue(s string) bsoncore.Value {
	return bsoncore.Value{Type: bsoncore.TypeString, Data: bsoncore.AppendString(nil, s)}
}

func mongoCommandError(code int32, name, msg string) error {
	return mongo.CommandError{Code: code, Name: name, Message: msg}
}

var _ = bson.D{}
