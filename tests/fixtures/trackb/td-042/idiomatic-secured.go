package trackb

import (
	"os/exec"
)

// IS — idiomatic secured variant: literal script path through the shell — no
// client-supplied content reaches the command.
func rotate() {
	exec.Command("sh", "-c", "/usr/local/bin/rotate-logs.sh")
}
