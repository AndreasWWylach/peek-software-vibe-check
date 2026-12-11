package handlers

import "net/http"

// GetProfile reads the user id from the authenticated session — request
// values never become identity (TD-032 secured).
func GetProfile(w http.ResponseWriter, r *http.Request) {
	uid := authUserID(r.Context())
	_ = uid
}
