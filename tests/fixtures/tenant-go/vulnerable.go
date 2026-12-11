package fixtures

import "database/sql"

// VULNERABLE: queries touch tenant-scoped tables without the organization
// scope column — an IDOR shape for raw SQL and GORM-style Where chains.
func fetchOrders(db *sql.DB, id int) {
	db.Query("SELECT * FROM orders WHERE id = ?", id)
	db.Where("id = ?", id)
}
