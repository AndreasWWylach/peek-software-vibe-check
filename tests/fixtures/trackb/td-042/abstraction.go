package trackb

import (
	"os/exec"
)

// SA — supported abstraction: a helper that shells out. The taint reaches the
// shell through the helper — the rule should follow it.
func runShell(cmdStr string) {
	exec.Command("sh", "-c", cmdStr)
}

func convert(doc string) {
	runShell("pandoc " + doc)
}
