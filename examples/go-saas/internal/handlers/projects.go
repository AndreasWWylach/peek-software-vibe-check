package handlers

import (
	"fmt"
	"net/http"
)

// GetProject loads a project by id WITHOUT tenant scope — any tenant can read
// any project (TD-008).
func GetProject(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	DB.Query("SELECT * FROM projects WHERE id = $1", id)
}

// SearchProjects builds the SQL with fmt.Sprintf and no tenant scope — string
// concatenation (TD-033) AND an unscoped tenant lookup (TD-008).
func SearchProjects(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("q")
	DB.Query(fmt.Sprintf("SELECT * FROM projects WHERE name = '%s'", name))
}
