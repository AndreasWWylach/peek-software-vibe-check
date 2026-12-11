package fixtures

import (
	"context"

	"github.com/openai/openai-go"
)

// VULNERABLE: no MaxTokens — output is unbounded and spend is unconstrained.
func chat(ctx context.Context, client *openai.Client) {
	client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    openai.ChatModelGPT4o,
		Messages: messages,
	})
}
