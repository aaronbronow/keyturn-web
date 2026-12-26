package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aaronbronow/keyturn/internal/nodesim"
)

func main() {
	port := envOr("PORT", "8090")
	dataDir := envOr("DATA_DIR", "/tmp/keyturn-nodesim")
	nodeLabel := envOr("NODE_LABEL", "Keyturn NodeSim (ubuntu-dev)")
	publicURL := os.Getenv("PUBLIC_URL")

	sim, err := nodesim.NewSimulator(nodesim.Config{
		DataDir:   dataDir,
		NodeLabel: nodeLabel,
		PublicURL: publicURL,
	})
	if err != nil {
		log.Fatalf("init nodesim: %v", err)
	}
	defer sim.StopRunner()

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           nodesim.NewHandler(sim),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		sim.StopRunner()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("keyturn-nodesim listening on :%s (data=%s, public_url=%q)", port, dataDir, publicURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
