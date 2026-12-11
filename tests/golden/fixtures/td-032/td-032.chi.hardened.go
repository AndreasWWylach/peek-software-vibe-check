package fixtures

import "net/http"

type session struct {
	UserID string
}

// HARDENED (chi router): URL params are non-identity keys; identity comes
// from the authenticated session — nothing here should fire.
func handler(r *http.Request, s session) {
	page := chi.URLParam(r, "page")
	uid := s.UserID
	_, _ = page, uid
}
