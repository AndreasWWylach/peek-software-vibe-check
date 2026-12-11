// Minimal offline stub of the openai-go SDK API surface the fixture uses.
// The teardown rules match SYNTAX (semgrep never compiles) and gosec
// type-checks against this stub — no network, no go.sum.
package openai

import "context"

type Client struct {
	Chat ChatService
}

type ChatService struct {
	Completions CompletionsService
}

type CompletionsService struct{}

type ChatCompletionNewParams struct {
	Model     string
	Messages  []interface{}
	MaxTokens int
}

func (CompletionsService) New(ctx context.Context, params ChatCompletionNewParams) {}

func NewClient() *Client { return &Client{} }

func Int(v int) int { return v }
