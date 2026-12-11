package main

import "strings"

// UA — unsupported abstraction: credential assembled at runtime — outside
// static hardcoded-credential analysis. Expected: silent at rule layer.
func buildKey() string {
	return strings.Join([]string{"sk", "live", "secret"}, "_")
}

var key = buildKey()

func main() {
	_ = key
}
