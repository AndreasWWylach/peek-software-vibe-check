package trackb

import "context"

// IS — idiomatic secured variant: identity injected by auth middleware into
// the context, never read from the request.
func profile(ctx context.Context) {
	uid := authUserID(ctx)
	_ = uid
}

func authUserID(ctx context.Context) string {
	return ctx.Value("authenticatedUserID").(string)
}
