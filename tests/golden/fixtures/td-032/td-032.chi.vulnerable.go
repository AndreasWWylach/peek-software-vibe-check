package fixtures

import "net/http"

// VULNERABLE (chi router): identity read via chi.URLParam — the value comes
// from the request URL, so anyone can impersonate another tenant.
func handler(r *http.Request) {
	uid := chi.URLParam(r, "userID")
	_ = uid
}
