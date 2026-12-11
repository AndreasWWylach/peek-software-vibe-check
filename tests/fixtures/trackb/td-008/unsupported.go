package trackb

import (
	"context"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// UA — unsupported abstraction: Mongo collection query, outside the SQL data
// model. Expected: silent at rule layer; the engine must disclose that tenant
// isolation is not verifiable for this data-access layer.
func findProjectMongo(ctx context.Context, coll *mongo.Collection, id string) {
	coll.FindOne(ctx, bson.M{"_id": id})
}
