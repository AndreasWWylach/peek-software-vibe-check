package trackb

import "database/sql"

// SN — correctly secured: the tenant column is in the query. NOTE: SQL
// identifiers in Go are conventionally snake_case (`organization_id`), which
// must be recognized as the tenant scope for the camelCase discovery result.
func getProjectScoped(db *sql.DB, orgID, id string) {
	db.Query("SELECT * FROM projects WHERE organization_id = $1 AND id = $2", orgID, id)
}
