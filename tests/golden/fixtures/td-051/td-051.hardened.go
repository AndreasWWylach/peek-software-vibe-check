package fixtures

// HARDENED: the tier is derived from the provider-verified subscription — the
// client never supplies it.
func update(sub Subscription) {
	tier := deriveTier(sub)
	user := Billing{BillingTier: tier}
	_, _ = tier, user
}
