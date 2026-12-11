module github.com/example/go-saas-secured

go 1.22

require github.com/openai/openai-go v1.0.0

replace github.com/openai/openai-go => ./stubs/openai

require github.com/stripe/stripe-go/v81 v81.0.0

replace github.com/stripe/stripe-go/v81 => ./stubs/stripe
