package trackb

import (
	"encoding/json"
	"net/http"
)

// VP — canonical vulnerable: decodes the raw body straight into the event — no
// signature verification, so anyone can forge a webhook and flip billing state.
func stripeWebhook(w http.ResponseWriter, r *http.Request) {
	var event map[string]interface{}
	json.NewDecoder(r.Body).Decode(&event)
	_ = event
}

var mux = http.NewServeMux()

func registerRoutes() {
	mux.HandleFunc("/webhook", stripeWebhook)
}
