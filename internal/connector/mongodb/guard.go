package mongodb

import (
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// MongoDB has no read-only session, so the guarantee that this connector never
// writes lives here: every command passes guard before it is sent, and the
// connector sends commands only through session.run and session.cursor. A test
// records every command on the wire during a full scan and checks it against
// allowedWire, which adds what the driver itself sends.

// readCommands are the only commands the connector sends.
var readCommands = map[string]bool{
	"hello": true, "ping": true, "buildInfo": true, "connectionStatus": true, "listDatabases": true,
	"listCollections": true, "usersInfo": true, "rolesInfo": true, "find": true, "aggregate": true,
	"serverStatus": true, "getCmdLineOpts": false, // getCmdLineOpts needs a privilege the connector does not ask for
}

// readStages are the aggregation stages the connector uses. $out and $merge
// write, $function and $accumulator run server-side JavaScript; none of them
// is listed, and a stage that is not listed is refused.
var readStages = map[string]bool{"$collStats": true, "$sample": true, "$match": true, "$limit": true, "$sort": true, "$project": true}

// guard refuses a command that is not on the read list.
func guard(cmd bson.D) error {
	if len(cmd) == 0 {
		return fmt.Errorf("mongodb: empty command")
	}
	name := cmd[0].Key
	if !readCommands[name] {
		return fmt.Errorf("mongodb: command %q is not a read command and is never sent", name)
	}
	for _, e := range cmd {
		if e.Key == "pipeline" {
			stages, ok := e.Value.(bson.A)
			if !ok {
				return fmt.Errorf("mongodb: the pipeline is not a list")
			}
			for _, st := range stages {
				d, ok := st.(bson.D)
				if !ok || len(d) != 1 || !readStages[d[0].Key] {
					return fmt.Errorf("mongodb: an aggregation stage is not on the read list")
				}
			}
		}
	}
	return nil
}
