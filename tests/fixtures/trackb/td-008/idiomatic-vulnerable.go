package trackb

import "gorm.io/gorm"

// IV — idiomatic GORM variant: tenant-scoped table queried without its tenant
// scope. The GORM `Where` shape is the idiomatic Go data access.
func findProject(db *gorm.DB, id string) {
	var project Project
	db.Where("id = ?", id).Find(&project)
}

type Project struct {
	ID             string
	OrganizationID string
}
