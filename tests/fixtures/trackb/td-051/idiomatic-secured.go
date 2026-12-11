package trackb

// IS — idiomatic secured variant: plan derived from the subscription record —
// never from the request.
func choosePlan(sub Subscription) {
	planID := sub.Plan.ID
	plan := Plan{ID: planID}
	_, _ = plan, planID
}
