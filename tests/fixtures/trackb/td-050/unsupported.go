package trackb

import "encoding/json"

// UA — unsupported abstraction: event received over a message bus, not HTTP —
// outside the HTTP webhook model. Expected: silent at rule layer; engine-level
// disclosure covers the unsupported transport.
func handleBusEvent(msg []byte) {
	var event map[string]interface{}
	json.Unmarshal(msg, &event)
	_ = event
}
