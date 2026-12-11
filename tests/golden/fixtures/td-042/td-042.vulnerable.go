package fixtures

import (
	"os/exec"
)

// VULNERABLE: a non-literal command runs through a shell — metacharacters are
// interpreted, unlike an argument array.
func run(cmdStr string) {
	exec.Command("sh", "-c", cmdStr)
}
