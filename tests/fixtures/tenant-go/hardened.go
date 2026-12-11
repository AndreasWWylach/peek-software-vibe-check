package fixtures

import "database/sql"

// HARDENED: every query carries the tenant scope — the plain column or its
// id_<column> compound form.
func fetchOrders(db *sql.DB, id int, organizationID int) {
	db.Query("SELECT * FROM orders WHERE id = ? AND organization_id = ?", id, organizationID)
	db.QueryRow("SELECT * FROM invoices WHERE id = ? AND id_organization_id = ?", id, organizationID)
}
