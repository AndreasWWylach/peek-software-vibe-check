package fixtures

import (
	"context"

	"github.com/openai/openai-go"
)

// HARDENED: MaxTokens caps the output and the spend.
func chat(ctx context.Context, client *openai.Client) {
	client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:     openai.ChatModelGPT4o,
		Messages:  messages,
		MaxTokens: openai.Int(512),
	})
}
