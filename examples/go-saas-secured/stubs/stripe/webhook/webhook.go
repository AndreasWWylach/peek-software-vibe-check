// Package webhook is a LOCAL STUB of the Stripe Go SDK's webhook package —
// ConstructEvent mirrors the real signature-verification entry point.
package webhook

// Event mirrors the SDK's event type.
type Event struct {
	ID   string
	Type string
}

// ConstructEvent verifies the webhook signature against the payload (stub:
// always succeeds) — the shape the TD-050 rule recognizes as the control.
func ConstructEvent(payload []byte, sig string, secret string) (Event, error) {
	return Event{ID: "evt_stub", Type: "event"}, nil
}
