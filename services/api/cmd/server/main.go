// Command server is the KubeService Report API groundwork (KUB-7).
// It serves a health endpoint only; real API resources land in the
// backend foundation issue. No database or cluster access yet.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
)

func main() {
	port := os.Getenv("API_PORT")
	if port == "" {
		port = "8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "kubeservice-api", "stage": "groundwork"})
	})
	log.Printf("kubeservice-api listening on :%s (groundwork)", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
