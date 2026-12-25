package mongodb

import (
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func BenchmarkBuildRow(b *testing.B) {
	doc, _ := bson.Marshal(bson.D{{Key: "_id", Value: int64(1234567)}, {Key: "name", Value: "person 1234"}, {Key: "email", Value: "user1234567@example.test"}, {Key: "n", Value: int32(1234567)},
		{Key: "address", Value: bson.D{{Key: "city", Value: "city 12"}, {Key: "zip", Value: "54321"}}}, {Key: "tags", Value: bson.A{"a1", "b2"}}})
	sc := newSchema()
	sc.add(doc)
	cols, _ := sc.columns()
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = c.Name
	}
	rb := newRowBuilder(names)
	b.ReportAllocs()
	b.SetBytes(int64(len(doc)))
	for b.Loop() {
		rb.build(doc)
	}
}
