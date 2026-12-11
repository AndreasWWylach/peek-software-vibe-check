package trackb

import (
	"context"
	"database/sql"
)

// IS — idiomatic secured variant: ExecContext with placeholder arguments.
func updateName(ctx context.Context, db *sql.DB, name string) {
	db.ExecContext(ctx, "UPDATE users SET display_name = $1", name)
}
