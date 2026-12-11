package fixtures

import (
	"database/sql"
	"fmt"
)

// VULNERABLE: the SQL string is built with fmt.Sprintf — input concatenated
// into the query instead of passed as a placeholder argument.
func lookup(db *sql.DB, term string) {
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", term))
}
