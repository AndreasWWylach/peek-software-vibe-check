package trackb

import (
	"database/sql"
)

// UA — unsupported abstraction: a query-builder style that takes placeholders
// (squirrel-like). Expected: silent at rule layer.
type builder struct{}

func (b builder) selectFrom(table string) builder  { return b }
func (b builder) where(clause string, args ...any) builder { return b }
func (b builder) toSQL() (string, []any)           { return "SELECT * FROM users WHERE name = $1", nil }

func findWithBuilder(db *sql.DB, name string) {
	query, args := builder{}.selectFrom("users").where("name = ?", name).toSQL()
	db.Query(query, args...)
}
