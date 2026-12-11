package handlers

import "net/http"

// GetProfile reads the user id from the request — anyone can impersonate
// another tenant by changing the query value (TD-032).
func GetProfile(w http.ResponseWriter, r *http.Request) {
	uid := r.URL.Query().Get("userId")
	_ = uid
}
