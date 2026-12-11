package trackb

import (
	"net/http"
)

// SA — supported abstraction: entitlement read via a request helper. The value
// still originates from the client — the rule should see through the helper.
func tierFromRequest(r *http.Request) string {
	return r.FormValue("tier")
}

func updateUser(r *http.Request) {
	billingTier := tierFromRequest(r)
	user := Billing{BillingTier: billingTier}
	_ = user
}
