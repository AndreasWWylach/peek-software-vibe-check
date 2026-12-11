package trackb

// UA — unsupported abstraction: entitlement from an unverified token claim — a
// different trust boundary the rule does not model. Expected: silent at rule
// layer; engine-level disclosure covers the unsupported boundary.
func tierFromToken(token string) string {
	claims := parseWithoutVerify(token)
	return claims["tier"]
}

func parseWithoutVerify(token string) map[string]string {
	return map[string]string{"tier": "free"}
}
