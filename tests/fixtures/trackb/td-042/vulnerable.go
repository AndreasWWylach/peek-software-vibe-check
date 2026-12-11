package trackb

import (
	"os/exec"
)

// VP — canonical vulnerable: a non-literal command runs through a shell —
// metacharacters are interpreted, unlike an argument array.
func run(cmdStr string) {
	exec.Command("sh", "-c", cmdStr)
}
