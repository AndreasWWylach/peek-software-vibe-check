package trackb

import (
	"encoding/json"
	"io"
	"net/http"
)

// IV — idiomatic vulnerable variant: body read then Unmarshal'd, PayPal-style.
func paypalWebhookHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var event map[string]interface{}
	json.Unmarshal(body, &event)
	_ = event
}
