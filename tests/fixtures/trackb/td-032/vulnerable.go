package trackb

import "net/http"

// VP — canonical vulnerable: identity is read straight from the request —
// anyone can impersonate another tenant by changing the query/form value.
func handler(r *http.Request) {
	uid := r.URL.Query().Get("userId")
	owner := r.FormValue("owner_id")
	account := r.PostFormValue("accountId")
	_, _, _ = uid, owner, account
}
