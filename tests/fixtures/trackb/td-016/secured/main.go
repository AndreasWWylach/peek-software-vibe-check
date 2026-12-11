package main

import "os"

// SN — correctly secured: the secret comes from the environment. A name-based
// provider observation is acceptable as advisory; it must NOT be scored as
// TD-016.
var stripeAPIKey = os.Getenv("STRIPE_API_KEY")

func main() {
	_ = stripeAPIKey
}
