package handlers

import (
	"io"
	"net/http"

	"github.com/stripe/stripe-go/v81/webhook"
)

// StripeWebhook verifies the provider signature on the raw body BEFORE the
// event is decoded — forged webhooks are rejected (TD-050 secured).
func StripeWebhook(w http.ResponseWriter, r *http.Request) {
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	event, err := webhook.ConstructEvent(payload, r.Header.Get("Stripe-Signature"), billingWebhookSecret())
	if err != nil {
		http.Error(w, "invalid signature", http.StatusBadRequest)
		return
	}
	_ = event
}

// billingWebhookSecret returns the configured webhook signing secret.
func billingWebhookSecret() string {
	return LoadBillingCredentials()
}
