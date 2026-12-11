package fixtures

import "net/http"

// VULNERABLE: identity is read straight from the request — anyone can
// impersonate another tenant by changing the query/form value.
func handler(r *http.Request) {
	uid := r.URL.Query().Get("userId")
	owner := req.FormValue("owner_id")
	account := request.PostFormValue("accountId")
	_, _, _ = uid, owner, account
}
