package handlers

import (
	"os/exec"
)

// ConvertDocument runs the conversion as an argument array — no shell, no
// metacharacter interpretation (TD-042 secured).
func ConvertDocument(doc string) error {
	return exec.Command("pandoc", doc, "-o", "out.pdf").Run()
}
