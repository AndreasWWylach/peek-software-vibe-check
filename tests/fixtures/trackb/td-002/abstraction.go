package trackb

import (
	"context"

	"github.com/openai/openai-go"
)

// SA — vulnerability behind a supported abstraction: the params struct is
// assembled by a helper, but the call still carries no token cap. The rule
// should follow the data and report it.
func paramsFor(model string) openai.ChatCompletionNewParams {
	return openai.ChatCompletionNewParams{Model: model, Messages: messages}
}

func chatViaHelper(ctx context.Context, client *openai.Client) {
	client.Chat.Completions.New(ctx, paramsFor("gpt-4o"))
}
