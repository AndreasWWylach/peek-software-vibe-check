package trackb

import "gorm.io/gorm"

// IS — idiomatic GORM secured: the tenant column appears in the WHERE clause
// (snake_case SQL identifiers — see secured.go note).
func findProjectScoped(db *gorm.DB, orgID, id string) {
	var project Project
	db.Where("projects.organization_id = ? AND projects.id = ?", orgID, id).Find(&project)
}
