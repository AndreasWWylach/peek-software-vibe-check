package handlers

import (
	"os/exec"
)

// ConvertDocument runs a client-supplied conversion through a shell — shell
// metacharacters are interpreted (TD-042).
func ConvertDocument(doc string) error {
	script := "pandoc " + doc + " -o out.pdf"
	return exec.Command("sh", "-c", script).Run()
}
