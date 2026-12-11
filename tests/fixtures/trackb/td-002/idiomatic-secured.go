package trackb

import (
	"context"

	"github.com/openai/openai-go"
)

// IS — idiomatic secured variant: cap carried by the modern field name
// (MaxCompletionTokens).
func chatCappedNew(ctx context.Context, client *openai.Client) {
	client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:                openai.ChatModelGPT4o,
		Messages:             messages,
		MaxCompletionTokens: openai.Int(2048),
	})
}
