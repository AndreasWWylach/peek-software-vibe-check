package trackb

import "database/sql"

// VP — canonical vulnerable: unscoped query on a tenant-scoped table.
func getProject(db *sql.DB, id string) {
	db.Query("SELECT * FROM projects WHERE id = $1", id)
}
