package main

// VP — canonical vulnerable: a secret-named variable initialized with a
// credential-shaped literal via the idiomatic short declaration.
func main() {
	secret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	_ = secret
}
