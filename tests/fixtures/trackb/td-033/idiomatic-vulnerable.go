package trackb

import (
	"context"
	"database/sql"
	"fmt"
)

// IV — idiomatic vulnerable variant: string-built DELETE via QueryRowContext.
func deleteSession(ctx context.Context, db *sql.DB, token string) {
	db.QueryRowContext(ctx, fmt.Sprintf("DELETE FROM sessions WHERE token = '%s'", token))
}
