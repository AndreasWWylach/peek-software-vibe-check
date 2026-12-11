package handlers

import "net/http"

// UpdateBilling derives the tier from the provider-verified subscription —
// the client never supplies it (TD-051 secured).
func UpdateBilling(w http.ResponseWriter, r *http.Request) {
	sub := currentSubscription()
	user := Billing{BillingTier: deriveTier(sub)}
	_ = user
}

// Billing carries the entitlement tier.
type Billing struct {
	BillingTier string
}

// Subscription mirrors the provider-verified subscription record.
type Subscription struct {
	PlanID string
}

// currentSubscription returns the subscription for the authenticated user
// (in a real app: loaded from the provider).
func currentSubscription() Subscription {
	return Subscription{PlanID: "pro_monthly"}
}

// deriveTier maps the provider-verified plan to the entitlement tier
// server-side.
func deriveTier(sub Subscription) string {
	if sub.PlanID == "pro_monthly" {
		return "pro"
	}
	return "free"
}
