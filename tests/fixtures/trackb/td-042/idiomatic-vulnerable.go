package trackb

import (
	"context"
	"os/exec"
)

// IV — idiomatic vulnerable variant: CommandContext with a script built from
// input.
func backup(ctx context.Context, target string) {
	script := "rsync -a " + target + " /backup/"
	exec.CommandContext(ctx, "bash", "-c", script)
}
