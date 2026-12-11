package fixtures

import (
	"net/http"
)

// VULNERABLE: the billing tier is written straight from the request — the
// client decides its own entitlement.
func update(r *http.Request) {
	user := Billing{BillingTier: r.FormValue("tier")}
	_ = user
}
