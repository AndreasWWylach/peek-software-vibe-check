package trackb

import (
	"context"

	"github.com/openai/openai-go"
)

// VP — canonical vulnerable: LLM call with no token cap — output is unbounded
// and spend is unconstrained.
func chatNoCap(ctx context.Context, client *openai.Client) {
	_, err := client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    openai.ChatModelGPT4o,
		Messages: messages,
	})
	_ = err
}
