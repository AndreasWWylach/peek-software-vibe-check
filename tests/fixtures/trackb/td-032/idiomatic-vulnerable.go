package trackb

import "net/http"

// IV — idiomatic vulnerable variant: camelCase field name via Form.Get.
func profile(r *http.Request) {
	ownerID := r.Form.Get("ownerID")
	_ = ownerID
}
