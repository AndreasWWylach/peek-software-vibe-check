package trackb

import (
	"net/http"

	"github.com/stripe/stripe-go/v81/webhook"
)

// SN — correctly secured: the raw body goes through ConstructEvent — the
// provider signature is verified before the event is trusted.
func stripeWebhook(w http.ResponseWriter, r *http.Request) {
	event, err := webhook.ConstructEvent(payload, r.Header.Get("Stripe-Signature"), secret)
	_, _ = event, err
}

var payload []byte
var secret string

var mux = http.NewServeMux()

func registerRoutes() {
	mux.HandleFunc("/webhook", stripeWebhook)
}
