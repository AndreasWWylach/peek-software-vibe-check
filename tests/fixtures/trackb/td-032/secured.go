package trackb

import "net/http"

type session struct {
	UserID  string
	OwnerID string
}

// SN — correctly secured: identity comes from the authenticated session;
// request values here are not identity keys, so nothing should fire.
func handler(r *http.Request, s session) {
	uid := s.UserID
	owner := s.OwnerID
	page := r.URL.Query().Get("page")
	email := r.FormValue("email")
	_, _, _, _ = uid, owner, page, email
}
