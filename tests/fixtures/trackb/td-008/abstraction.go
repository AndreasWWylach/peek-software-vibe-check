package trackb

import "database/sql"

// SA — supported abstraction shape: query text held in a package constant
// (sqlc-style generation) and passed to Query. The rule should resolve the
// constant and see the unscoped table access.
const getProjectSQL = `SELECT * FROM projects WHERE id = $1`

func getProjectConst(db *sql.DB, id string) {
	db.Query(getProjectSQL, id)
}
