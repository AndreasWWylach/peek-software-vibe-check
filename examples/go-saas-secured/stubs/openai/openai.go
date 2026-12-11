// Package openai is a LOCAL STUB of the openai-go SDK surface the fixture
// exercises — the secured app stays hermetic (no network, no external deps),
// while gosec and the engine's semgrep patterns see realistic shapes.
package openai

import "context"

// ChatCompletionNewParams mirrors the SDK's request struct.
type ChatCompletionNewParams struct {
	Model               string
	Messages            any
	MaxTokens           *int
	MaxCompletionTokens *int
}

// Completions mirrors the SDK call site `client.Chat.Completions.New(...)`.
type Completions struct{}

// New is the SDK entry point the TD-002 rule pattern matches.
func (c *Completions) New(ctx context.Context, p ChatCompletionNewParams) (any, error) {
	return nil, nil
}

// ChatService carries the nested Completions service.
type ChatService struct {
	Completions *Completions
}

// NewChatService builds the nested service tree.
func NewChatService() *ChatService {
	return &ChatService{Completions: &Completions{}}
}

// Client mirrors the SDK client with its Chat service.
type Client struct {
	Chat *ChatService
}

// NewClient builds the stub client.
func NewClient() *Client {
	return &Client{Chat: NewChatService()}
}
