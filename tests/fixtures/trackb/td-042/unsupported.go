package trackb

// UA — unsupported abstraction: direct exec syscall, outside os/exec.
// Expected: silent at rule layer (gosec taint handles os/exec shapes only).
type syscallStub struct{}

func rawExec(path string) {
	syscallStub{}.exec(path, nil)
}

func (s syscallStub) exec(path string, args []string) {}
