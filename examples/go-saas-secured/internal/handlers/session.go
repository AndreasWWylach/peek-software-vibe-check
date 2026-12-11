package handlers

import "context"

// Session identity — the secured handlers derive the authenticated user and
// organization from the request context (injected by auth middleware), never
// from request values.

// authUserID returns the authenticated user id from the context.
func authUserID(ctx context.Context) string {
	id, _ := ctx.Value("authenticatedUserID").(string)
	return id
}

// authOrgID returns the authenticated organization id from the context.
func authOrgID(ctx context.Context) string {
	id, _ := ctx.Value("authenticatedOrgID").(string)
	return id
}
