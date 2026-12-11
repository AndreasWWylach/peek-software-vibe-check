package handlers

import (
	"encoding/json"
	"net/http"
)

// StripeWebhook decodes the raw body straight into the event — no signature
// verification, so anyone can forge a webhook and flip billing state
// (TD-050).
func StripeWebhook(w http.ResponseWriter, r *http.Request) {
	var event map[string]interface{}
	json.NewDecoder(r.Body).Decode(&event)
	_ = event
}
