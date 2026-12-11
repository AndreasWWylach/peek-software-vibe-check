package trackb

import "net/http"

// SA — supported abstraction: identity read via a router helper
// (chi.URLParam). The value still comes from the request — the rule should
// see through the helper.
func byParam(r *http.Request) {
	uid := chiURLParam(r, "userID")
	_ = uid
}

func chiURLParam(r *http.Request, key string) string {
	return r.URL.Query().Get(key)
}
