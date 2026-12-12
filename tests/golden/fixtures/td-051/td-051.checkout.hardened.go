package fixtures

import (
	"net/http"
)

// HARDENED (REG-012): checkout plan selection — the client picks what to BUY;
// the entitlement is granted server-side after payment verification. Writing
// PriceID must NOT trigger TD-051.
type createCheckoutRequest struct {
	PriceID    string
	SuccessURL string
	CancelURL  string
}

func createCheckoutSession(r *http.Request) createCheckoutRequest {
	return createCheckoutRequest{
		PriceID:    r.FormValue("price_id"),
		SuccessURL: "/billing/success",
		CancelURL:  "/pricing",
	}
}
