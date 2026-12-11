package trackb

import "net/http"

// SA — supported abstraction: identity read via the chi router helper
// (chi.URLParam). The value still comes from the request — the rule should
// see it.
func byParam(r *http.Request) {
	uid := chi.URLParam(r, "userID")
	_ = uid
}
