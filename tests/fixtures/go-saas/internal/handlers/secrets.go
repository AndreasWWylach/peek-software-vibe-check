package handlers

// rotateStripeSecret is a hardcoded credential (TD-016) — gosec flags the
// credential-shaped literal, and the engine maps it to TD-016.
func LoadBillingCredentials() string {
	secret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	return secret
}
