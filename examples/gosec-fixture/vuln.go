package main

// Deliberately vulnerable Go fixture — each shape is caught by a different
// layer: gosec taint (G702/G204), gosec SQL (G201/G202), and the Go TD-002
// semgrep rule (LLM call without MaxTokens).

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
)

func main() {
	userInput := os.Args[1]
	cmd := exec.Command("sh", "-c", userInput)
	_ = cmd.Run()

	db, _ := sql.Open("sqlite3", "x.db")
	_ = db.QueryRow("SELECT * FROM users WHERE id = " + userInput)

	client.Chat.Completions.New(context.Background(), openai.ChatCompletionNewParams{
		Model:    "gpt-4o",
		Messages: nil,
	})
}
