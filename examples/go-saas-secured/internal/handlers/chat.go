package handlers

import (
	"context"

	"github.com/openai/openai-go"
)

// SummarizeDocument calls the LLM with an explicit token cap — output and
// spend are bounded (TD-002 secured).
func SummarizeDocument(ctx context.Context) {
	client := openai.NewClient()
	maxTokens := 512
	client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:     "gpt-4o",
		Messages:  nil,
		MaxTokens: &maxTokens,
	})
}
