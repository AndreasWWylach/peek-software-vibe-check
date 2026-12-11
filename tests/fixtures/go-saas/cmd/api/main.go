package main

import (
	"database/sql"
	"net/http"

	"go-saas/internal/handlers"
)

func main() {
	handlers.DB = &sql.DB{}

	mux := http.NewServeMux()
	mux.HandleFunc("/projects/{id}", handlers.GetProject)
	mux.HandleFunc("/projects", handlers.SearchProjects)
	mux.HandleFunc("/webhook/stripe", handlers.StripeWebhook)
	mux.HandleFunc("/billing/update", handlers.UpdateBilling)
	mux.HandleFunc("/users/me", handlers.GetProfile)

	_ = http.ListenAndServe(":8080", mux)
}
