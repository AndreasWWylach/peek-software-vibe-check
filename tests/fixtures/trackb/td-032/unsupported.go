package trackb

// UA — unsupported abstraction: identity from gRPC metadata (a different trust
// boundary). Expected: silent at rule layer; engine-level disclosure covers
// the unsupported transport.
type metadataMap map[string][]string

func byMetadata(md metadataMap) string {
	values := md["x-user-id"]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
