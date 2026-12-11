package handlers

import "net/http"

// UpdateBilling grants the tier straight from the request — the client decides
// its own entitlement (TD-051).
func UpdateBilling(w http.ResponseWriter, r *http.Request) {
	billingTier := r.FormValue("tier")
	user := Billing{BillingTier: billingTier}
	_ = user
}

type Billing struct {
	BillingTier string
}
