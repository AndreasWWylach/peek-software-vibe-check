package trackb

import (
	"context"
)

// UA — unsupported abstraction: a different LLM SDK the rule does not model.
// Expected: silent at rule layer; the engine-level limitation disclosure is
// validated by the end-to-end go-saas fixture.
func anthropicChat(ctx context.Context, client *anthropicClient) {
	client.Messages.New(ctx, anthropicMessageParams{Model: "claude-sonnet"})
}

type anthropicClient struct{}
type anthropicMessageParams struct{ Model string }

func (c *anthropicClient) Messages() *anthropicMessages { return nil }

type anthropicMessages struct{}

func (m *anthropicMessages) New(ctx context.Context, p anthropicMessageParams) {}
