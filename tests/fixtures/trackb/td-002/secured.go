package trackb

import (
	"context"

	"github.com/openai/openai-go"
)

// SN — correctly secured: MaxTokens caps the output and the spend.
func chatCapped(ctx context.Context, client *openai.Client) {
	client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:     openai.ChatModelGPT4o,
		Messages:  messages,
		MaxTokens: openai.Int(512),
	})
}
