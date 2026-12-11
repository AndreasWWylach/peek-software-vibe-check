package main

import "os"

// IS — idiomatic secured variant: secret loaded from the environment at
// startup, missing → fail fast.
func loadSecret() string {
	value := os.Getenv("APP_PASSWORD")
	if value == "" {
		panic("APP_PASSWORD not set")
	}
	return value
}

var appPassword = loadSecret()

func main() {
	_ = appPassword
}
