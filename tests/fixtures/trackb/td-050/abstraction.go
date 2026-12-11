package trackb

import (
	"encoding/json"
	"net/http"
)

// SA — supported abstraction: the decode happens in a shared helper. The
// vulnerable shape is identical — the rule should see through the helper.
func decodeWebhook(r *http.Request, event interface{}) error {
	return json.NewDecoder(r.Body).Decode(event)
}

func stripeWebhookHelper(w http.ResponseWriter, r *http.Request) {
	var event map[string]interface{}
	decodeWebhook(r, &event)
}
