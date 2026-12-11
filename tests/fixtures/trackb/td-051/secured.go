package trackb

// SN — correctly secured: the tier is derived from the provider-verified
// subscription — the client never supplies it.
func update(sub Subscription) {
	tier := deriveTier(sub)
	user := Billing{BillingTier: tier}
	_, _ = tier, user
}

type Subscription struct {
	Plan Plan
}

type Plan struct {
	ID string
}

func deriveTier(sub Subscription) string {
	return "pro"
}
