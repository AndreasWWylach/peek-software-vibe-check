package trackb

import (
	"database/sql"
	"fmt"
)

// SA — supported abstraction: the query is built by a helper, then executed.
// The rule should follow the data flow and report the string-built SQL.
func userQuery(name string) string {
	return fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
}

func findUser(db *sql.DB, name string) {
	db.Query(userQuery(name))
}
