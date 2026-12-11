package trackb

import (
	"encoding/json"
	"net/http"

	"github.com/stripe/stripe-go/v81/webhook"
)

// IS — idiomatic secured variant: signature verified in the same handler
// before the body is decoded.
func stripeWebhookSecure(w http.ResponseWriter, r *http.Request) {
	event, err := webhook.ConstructEvent(payload, r.Header.Get("Stripe-Signature"), secret)
	if err != nil {
		return
	}
	var ev map[string]interface{}
	json.NewDecoder(r.Body).Decode(&ev)
	_, _ = ev, event
}

var payload []byte
var secret string
