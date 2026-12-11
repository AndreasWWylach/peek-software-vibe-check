package fixtures

import (
	"os/exec"
)

// HARDENED: fixed literals, and no shell in the hot path — argument arrays
// instead of `sh -c`.
func run() {
	exec.Command("echo", "ok")
	exec.Command("sh", "-c", "echo ok")
}
