package trackb

import (
	"database/sql"
)

// SN — correctly secured: the raw value is passed as a placeholder argument —
// the driver escapes it, never the string.
func lookup(db *sql.DB, term string) {
	db.Query("SELECT * FROM users WHERE name = $1", term)
}
