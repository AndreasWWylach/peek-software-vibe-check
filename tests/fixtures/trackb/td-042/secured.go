package trackb

import (
	"os/exec"
)

// SN — correctly secured: fixed literals and argument arrays instead of
// `sh -c` with a variable.
func run() {
	exec.Command("echo", "ok")
	exec.Command("sh", "-c", "echo ok")
}
