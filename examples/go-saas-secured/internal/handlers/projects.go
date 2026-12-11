package handlers

import (
	"net/http"
)

// GetProject loads a project WITH tenant scope — the organization comes from
// the authenticated session, and the query filters on it (TD-008 secured).
func GetProject(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	orgID := authOrgID(r.Context())
	DB.Query("SELECT * FROM projects WHERE organization_id = $1 AND id = $2", orgID, id)
}

// SearchProjects uses placeholder arguments and the tenant filter — no string
// building, no unscoped lookup (TD-008/TD-033 secured).
func SearchProjects(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("q")
	orgID := authOrgID(r.Context())
	DB.Query("SELECT * FROM projects WHERE organization_id = $1 AND name = $2", orgID, name)
}
