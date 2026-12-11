package main

// SA — supported abstraction: a settings struct with a secret-named field and
// a credential-shaped literal in the same expression. Config structs are the
// idiomatic Go default mechanism — the detector should cover them.
type settings struct {
	APIKey string
}

var prod = settings{APIKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}

func main() {
	_ = prod
}
