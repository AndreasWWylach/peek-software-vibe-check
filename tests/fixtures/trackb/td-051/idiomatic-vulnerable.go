package trackb

import (
	"net/http"
)

// IV — idiomatic vulnerable variant: plan id read from the request, then used
// to grant the plan.
func choosePlan(r *http.Request) {
	planID := r.FormValue("plan_id")
	plan := Plan{ID: planID}
	_ = plan
}
