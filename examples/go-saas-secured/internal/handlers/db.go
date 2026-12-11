package handlers

import "database/sql"

// DB is wired by main() from the connection pool. A package-level handle keeps
// the handlers compiling against the stdlib without a DI framework.
var DB *sql.DB
