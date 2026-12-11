package handlers

import (
	"context"

	"github.com/openai/openai-go"
)

// SummarizeDocument calls the LLM with NO token cap — output is unbounded and
// spend is unconstrained (TD-002).
func SummarizeDocument(ctx context.Context) {
	client := openai.NewClient()
	client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model:    "gpt-4o",
		Messages: nil,
	})
}
