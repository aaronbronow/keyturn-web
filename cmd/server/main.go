package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/aaronbronow/keyturn/internal/twoperson"
	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

func main() {
	port := envOr("PORT", "8080")
	chainPath := envOr("CHAIN_PATH", "./data/chain.yaml")
	mqttTCPAddr := os.Getenv("MQTT_TCP_ADDR")
	publicURL := strings.TrimRight(os.Getenv("PUBLIC_URL"), "/")
	enableDemo := envOr("ENABLE_DEMO_CONTROLS", "true") != "false"

	cfg := twoperson.DefaultConfig()
	if s := os.Getenv("YC_EPOCH_KEY"); s != "" {
		cfg.EpochKey = s
	}
	for i := 1; i <= 4; i++ {
		if s := os.Getenv(fmt.Sprintf("YC_TERM_%d_SECRET", i)); s != "" {
			cfg.TerminalSecrets[fmt.Sprintf("term-%d", i)] = s
		}
	}

	store := yamlchain.NewStore(chainPath)
	if _, err := os.Stat(chainPath); errors.Is(err, os.ErrNotExist) {
		if _, initErr := store.Init("event: server_genesis\nservice: keyturn", "", nil); initErr != nil {
			log.Fatalf("init chain at %s: %v", chainPath, initErr)
		}
		log.Printf("initialized new chain at %s", chainPath)
	}

	engine := twoperson.NewEngine(store, cfg)
	broker, err := twoperson.StartBroker(engine, mqttTCPAddr)
	if err != nil {
		log.Fatalf("start mqtt broker: %v", err)
	}
	defer func() {
		if err := broker.Close(); err != nil {
			log.Printf("close mqtt broker: %v", err)
		}
	}()

	handler := NewHandler(engine, store, broker, cfg, publicURL, enableDemo)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("keyturn server listening on :%s (chain=%s, mqtt_tcp=%q)", port, chainPath, mqttTCPAddr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// NewHandler constructs the HTTP mux for the Keyturn switchboard, web UI, SSE stream, and /mqtt WS proxy.
func NewHandler(
	engine *twoperson.Engine,
	store *yamlchain.Store,
	broker *twoperson.Broker,
	cfg twoperson.Config,
	publicURL string,
	enableDemo bool,
) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /mqtt", broker.WSProxyHandler())

	serveMobile := func(w http.ResponseWriter, r *http.Request) {
		data, err := twoperson.WebFS.ReadFile("web/mobile.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	}
	mux.HandleFunc("GET /{$}", serveMobile)
	mux.HandleFunc("GET /join/{token}", serveMobile)

	mux.HandleFunc("GET /sim", func(w http.ResponseWriter, r *http.Request) {
		data, err := twoperson.WebFS.ReadFile("web/sim.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("GET /booth", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/booth/term-1", http.StatusFound)
	})

	mux.HandleFunc("GET /booth/{id}", func(w http.ResponseWriter, r *http.Request) {
		data, err := twoperson.WebFS.ReadFile("web/booth.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("GET /static/{path...}", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.PathValue("path"), "/")
		if rel == "" || strings.Contains(rel, "..") {
			http.NotFound(w, r)
			return
		}
		data, err := twoperson.WebFS.ReadFile("web/" + rel)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(rel, ".js") {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		}
		_, _ = w.Write(data)
	})

	baseURLForReq := func(r *http.Request) string {
		if publicURL != "" {
			return publicURL
		}
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		return fmt.Sprintf("%s://%s", scheme, r.Host)
	}

	mux.HandleFunc("GET /qr.png", func(w http.ResponseWriter, r *http.Request) {
		png, err := qrcode.Encode(baseURLForReq(r)+"/", qrcode.Medium, 256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	})

	mux.HandleFunc("GET /api/qr-join.png", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(r.URL.Query().Get("token"))
		if token == "" {
			http.Error(w, "token query param required", http.StatusBadRequest)
			return
		}
		png, err := qrcode.Encode(baseURLForReq(r)+"/join/"+token, qrcode.Medium, 256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	})

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		state, err := engine.CurrentState()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		status, _ := store.Status()
		report, _ := store.Verify()
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":         report.Valid,
			"state":         state,
			"status":        status,
			"verify_report": report,
		})
	})

	mux.HandleFunc("GET /api/chain", func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(store.Path())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write(raw)
	})

	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch, cancel := engine.SubscribeSSE()
		defer cancel()

		if state, err := engine.CurrentState(); err == nil {
			b, _ := json.Marshal(state)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		}

		keepalive := time.NewTicker(15 * time.Second)
		defer keepalive.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-keepalive.C:
				_, _ = w.Write([]byte(": keepalive\n\n"))
				flusher.Flush()
			case state, ok := <-ch:
				if !ok {
					return
				}
				b, _ := json.Marshal(state)
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("POST /api/locks", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Actor string `json:"actor"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		resp, err := engine.CreateLock(body.Actor)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("POST /api/locks/claim", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Token string `json:"token"`
			Actor string `json:"actor"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		resp, err := engine.ClaimLock(body.Token, body.Actor)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("POST /api/calls/end", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RoomID string `json:"room_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RoomID == "" {
			writeJSONError(w, http.StatusBadRequest, "room_id required")
			return
		}
		state, err := engine.EndCall(body.RoomID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, state)
	})

	if enableDemo {
		mux.HandleFunc("GET /api/sim-config", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"terminals": cfg.TerminalSecrets,
			})
		})
		mux.HandleFunc("POST /api/demo/tamper", func(w http.ResponseWriter, r *http.Request) {
			state, err := engine.TamperDemo()
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, state)
		})
		mux.HandleFunc("POST /api/demo/reset", func(w http.ResponseWriter, r *http.Request) {
			state, err := engine.ResetChain()
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, state)
		})
	}

	return logRequests(mux)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacker not supported")
	}
	return h.Hijack()
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		log.Printf("http %s %s %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
	})
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
