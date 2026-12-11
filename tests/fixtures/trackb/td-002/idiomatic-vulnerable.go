package trackb

import (
	"context"

	"github.com/openai/openai-go"
)

// IV — idiomatic vulnerable variant: legacy ChatCompletionRequest shape without
// a MaxTokens cap.
func completeLegacy(ctx context.Context, client *openai.Client) {
	client.Chat.Completions.New(ctx, openai.ChatCompletionRequest{
		Model:    "gpt-4o",
		Messages: nil,
	})
}
