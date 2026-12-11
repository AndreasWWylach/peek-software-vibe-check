package handlers

import "os"

// LoadBillingCredentials reads the secret from the environment and fails fast
// when it is missing — no hardcoded credential (TD-016 secured).
func LoadBillingCredentials() string {
	secret := os.Getenv("STRIPE_WEBHOOK_SECRET")
	if secret == "" {
		panic("STRIPE_WEBHOOK_SECRET is not set")
	}
	return secret
}
