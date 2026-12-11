package main

// IV — idiomatic vulnerable variant: connection-string style credential in a
// secret-named variable.
func main() {
	dbPassword := "postgres:postgres@localhost:5432/prod"
	_ = dbPassword
}
