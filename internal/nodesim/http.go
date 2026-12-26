package nodesim

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gorilla/websocket"
	qrcode "github.com/skip2/go-qrcode"
)

//go:embed web/index.html web/demo.html
var webFS embed.FS

var wsUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// NewHandler wires the mobile control UI, pairing QRs, chain/delta APIs, 2FA endpoints, topics, and local Nostr relay.
func NewHandler(sim *Simulator) http.Handler {
	mux := http.NewServeMux()

	baseURLForReq := func(r *http.Request) string {
		if sim.cfg.PublicURL != "" {
			return strings.TrimRight(sim.cfg.PublicURL, "/")
		}
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		return fmt.Sprintf("%s://%s", scheme, r.Host)
	}

	// Mobile-first Control UI
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		data, err := webFS.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	// Guided 6-Act Feasibility Demo UI
	mux.HandleFunc("GET /demo", func(w http.ResponseWriter, r *http.Request) {
		data, err := webFS.ReadFile("web/demo.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	// Latest verified chain blocks for live proof inspection
	mux.HandleFunc("GET /api/sim/blocks/tail", func(w http.ResponseWriter, r *http.Request) {
		n := 6
		if raw := r.URL.Query().Get("n"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 50 {
				n = parsed
			}
		}
		blocks, err := sim.store.ReadTail(n)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"blocks": []any{}, "error": err.Error()})
			return
		}
		out := make([]map[string]any, 0, len(blocks))
		for _, blk := range blocks {
			out = append(out, map[string]any{
				"index":          blk.Index,
				"data_raw":       blk.DataRaw,
				"data_hash":      blk.Meta["data_hash"],
				"prev_meta_hash": blk.Meta["prev_meta_hash"],
				"meta_hash":      blk.Meta["meta_hash"],
				"timestamp":      blk.Meta["timestamp"],
				"signer_pubkey":  blk.Meta["signer_pubkey"],
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"blocks": out})
	})

	// Health check
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "node_id": sim.nodeID})
	})

	// Simulator Control Plane API
	mux.HandleFunc("GET /api/sim/state", func(w http.ResponseWriter, r *http.Request) {
		base := baseURLForReq(r)
		snap := sim.Snapshot()
		totpURI := fmt.Sprintf(
			"otpauth://totp/Keyturn%%20NodeSim:aaron@sim.local?secret=%s&issuer=Keyturn%%20NodeSim&digits=6&period=30",
			snap.TotpSecretB32,
		)
		keyturnURI := fmt.Sprintf(
			"keyturn://pair?secret=%s&epoch_key=%s&slot=42&label=%s&issuer=Keyturn%%20NodeSim",
			snap.TotpSecretB32, url.QueryEscape(snap.EpochKey), url.QueryEscape("Rack 01 · Slot 42"),
		)
		writeJSON(w, http.StatusOK, map[string]any{
			"snapshot":          snap,
			"base_url":          base,
			"node_pairing_json": sim.NodePairingJSON(base),
			"totp_uri":          totpURI,
			"keyturn_uri":       keyturnURI,
		})
	})

	mux.HandleFunc("GET /api/sim/events", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch, unsub := sim.SubscribeTimeline()
		defer unsub()

		// Send initial ready comment
		_, _ = fmt.Fprint(w, ": connected\n\n")
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case ev := <-ch:
				b, _ := json.Marshal(ev)
				_, _ = fmt.Fprintf(w, "event: timeline\ndata: %s\n\n", b)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("GET /api/push-sim/sse", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch, unsub := sim.SubscribePush()
		defer unsub()

		_, _ = fmt.Fprint(w, ": push-sim-ready\n\n")
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case env := <-ch:
				b, _ := json.Marshal(env)
				_, _ = fmt.Fprintf(w, "event: push\ndata: %s\n\n", b)
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("POST /api/sim/trigger", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Kind               string   `json:"kind"`
			Topic              string   `json:"topic"`
			Message            string   `json:"message"`
			EventID            string   `json:"event_id"`
			ClientID           string   `json:"client_id"`
			Choice             string   `json:"choice"`
			VirtualFirstTurn   bool     `json:"virtual_first_turn"`
			AutoCompleteDelay  int64    `json:"auto_complete_delay_ms"`
			SignerIndex        int      `json:"signer_index"`
			Priority           int      `json:"priority"`
			Choices            []string `json:"choices"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		switch req.Kind {
		case "2fa":
			ap, err := sim.TriggerApproval("2fa", "infra-helper", "secrets.fetch", "prod/deploy-key (15m)", 120)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ap)
		case "block_alert":
			ap, err := sim.TriggerApproval("block_alert", "worker-04", "egress.anomaly", "198.51.100.42:443 (unlisted)", 120)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ap)
		case "multikey_2of2_unlock":
			ev, err := sim.OpenMultiKeyEvent("unlock/rack-01", "Unlock rack-01 timed gate", 2, nil, 45_000, 6, req.VirtualFirstTurn, req.AutoCompleteDelay)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ev)
		case "multikey_dtl_lock":
			ev, err := sim.OpenMultiKeyEvent("distance_lock/rack-01", "Unlock rack-01 distance-gated lock", 2, nil, 0, 6, req.VirtualFirstTurn, req.AutoCompleteDelay)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ev)
		case "multikey_2of3_vote":
			ev, err := sim.OpenMultiKeyEvent("vote/policy-42", "Vote on egress policy-42", 2, []string{"approve", "reject"}, 60_000, 8, req.VirtualFirstTurn, req.AutoCompleteDelay)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ev)
		case "multikey_approve":
			ev, err := sim.OpenMultiKeyEvent("approve/prod-deploy", "Approve production release", 2, []string{"approve", "reject"}, 60_000, 6, req.VirtualFirstTurn, req.AutoCompleteDelay)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ev)
		case "virtual_turn":
			ev, err := sim.VirtualTurnEvent(req.EventID, req.SignerIndex, req.Choice)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, ev)
		case "mobile_turn":
			ev, err := sim.ExternalTurnEvent(req.EventID, req.ClientID, req.Choice, "")
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, ev)
		case "agent_birth", "acl_updated", "container_banned":
			idx, hash, err := sim.EmitChainRuleEvent(req.Kind)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"block_index": idx, "meta_hash": hash})
		case "ntfy_alert":
			topic := req.Topic
			if topic == "" {
				topic = "aicomputer-alerts"
			}
			prio := req.Priority
			if prio == 0 {
				prio = 4
			}
			msg := sim.PublishTopic(TopicMessage{
				Topic:    topic,
				Title:    "Simulated alert on surf-elitedesk",
				Body:     "Storage reached 88% capacity on /data.",
				Priority: prio,
				Tags:     []string{"storage", "sim"},
			})
			writeJSON(w, http.StatusCreated, msg)
		case "stale_wake", "dtl_exceeded", "spam_burst", "rollover", "tamper":
			detail, err := sim.InjectFault(req.Kind)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "detail": detail})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported trigger kind: " + req.Kind})
		}
	})

	mux.HandleFunc("POST /api/sim/runner", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Action      string  `json:"action"`
			Preset      string  `json:"preset"`
			Speed       float64 `json:"speed"`
			ClockSkewMs *int64  `json:"clock_skew_ms"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		cfg := sim.ConfigureRunner(req.Action, req.Preset, req.Speed, req.ClockSkewMs)
		writeJSON(w, http.StatusOK, cfg)
	})

	mux.HandleFunc("POST /api/sim/reset", func(w http.ResponseWriter, r *http.Request) {
		if err := sim.Reset(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/sim/verify-otp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"authenticated": false, "error": err.Error()})
			return
		}
		res, ok, err := sim.VerifyOTP(req.Code)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"authenticated": false, "error": err.Error()})
			return
		}
		if !ok {
			writeJSON(w, http.StatusUnauthorized, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// QR PNG generators for one-scan mobile pairing
	serveQR := func(w http.ResponseWriter, content string) {
		png, err := qrcode.Encode(content, qrcode.Medium, 280)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(png)
	}
	mux.HandleFunc("GET /qr/url.png", func(w http.ResponseWriter, r *http.Request) {
		serveQR(w, baseURLForReq(r))
	})
	mux.HandleFunc("GET /qr/node.png", func(w http.ResponseWriter, r *http.Request) {
		serveQR(w, sim.NodePairingJSON(baseURLForReq(r)))
	})
	mux.HandleFunc("GET /qr/totp.png", func(w http.ResponseWriter, r *http.Request) {
		snap := sim.Snapshot()
		uri := fmt.Sprintf("otpauth://totp/Keyturn%%20NodeSim:aaron@sim.local?secret=%s&issuer=Keyturn%%20NodeSim&digits=6&period=30", snap.TotpSecretB32)
		serveQR(w, uri)
	})
	mux.HandleFunc("GET /qr/keyturn.png", func(w http.ResponseWriter, r *http.Request) {
		snap := sim.Snapshot()
		uri := fmt.Sprintf("keyturn://pair?secret=%s&epoch_key=%s&slot=42&label=%s&issuer=Keyturn%%20NodeSim",
			snap.TotpSecretB32, url.QueryEscape(snap.EpochKey), url.QueryEscape("Rack 01 · Slot 42"))
		serveQR(w, uri)
	})

	// Real Keyturn Android & Switchboard Wire Endpoints
	serveChain := func(source string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			raw, err := sim.RawChain(source)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
			_, _ = w.Write([]byte(raw))
		}
	}
	mux.HandleFunc("GET /api/chain", serveChain("/api/chain"))
	mux.HandleFunc("GET /api/chain.yaml", serveChain("/api/chain.yaml"))

	mux.HandleFunc("POST /api/locks", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Actor string `json:"actor"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		ticket, err := sim.CreateSwitchboardLock(req.Actor)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, ticket)
	})

	mux.HandleFunc("GET /api/2fa/pending", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"node_id":      sim.nodeID,
			"server_ts_ms": sim.Snapshot().ServerNowMs,
			"pending":      sim.PendingApprovals(),
		})
	})

	mux.HandleFunc("POST /api/2fa/verdict", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RequestID    string `json:"request_id"`
			Decision     string `json:"decision"`
			SignerPubkey string `json:"signer_pubkey"`
			SignerSig    string `json:"signer_sig"`
			DecidedAt    int64  `json:"decided_at"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		res, err := sim.SubmitVerdict(req.RequestID, req.Decision, req.SignerPubkey, req.SignerSig, req.DecidedAt)
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"accepted": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// Multi-Key Delta Wire API (/chains/{topic}/delta, /chains/{topic}/events, /chains/{topic}/blocks)
	mux.HandleFunc("/chains/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/chains/")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(rest, "/delta"):
			sinceIdx := -1
			if raw := r.URL.Query().Get("since_index"); raw != "" {
				if parsed, err := strconv.Atoi(raw); err == nil {
					sinceIdx = parsed
				}
			}
			sinceHash := r.URL.Query().Get("since_hash")
			res, code, err := sim.DeltaSince(sinceIdx, sinceHash)
			if err != nil {
				writeJSON(w, code, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, code, res)

		case r.Method == http.MethodPost && strings.HasSuffix(rest, "/events"):
			topic := strings.TrimSuffix(rest, "/events")
			var req struct {
				Message              string   `json:"message"`
				QuorumRequired       int      `json:"quorum_required"`
				Choices              []string `json:"choices"`
				TimeToLiveMs         int64    `json:"time_to_live_ms"`
				DistanceToLiveBlocks int      `json:"distance_to_live_blocks"`
				VirtualFirstTurn     bool     `json:"virtual_first_turn"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ev, err := sim.OpenMultiKeyEvent(topic, req.Message, req.QuorumRequired, req.Choices, req.TimeToLiveMs, req.DistanceToLiveBlocks, req.VirtualFirstTurn, 0)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ev)

		case r.Method == http.MethodPost && strings.HasSuffix(rest, "/blocks"):
			var req struct {
				EventID     string `json:"event_id"`
				ClientID    string `json:"client_id"`
				Choice      string `json:"choice"`
				ProofSHA256 string `json:"proof_sha256"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			ev, err := sim.ExternalTurnEvent(req.EventID, req.ClientID, req.Choice, req.ProofSHA256)
			if err != nil {
				writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, ev)

		default:
			http.NotFound(w, r)
		}
	})

	// ntfy.sh-style REST + SSE Topics
	mux.HandleFunc("POST /topics/{topic}", func(w http.ResponseWriter, r *http.Request) {
		topic := r.PathValue("topic")
		bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		prio, _ := strconv.Atoi(r.Header.Get("X-Priority"))
		exp, _ := strconv.ParseInt(r.Header.Get("X-Expires-At"), 10, 64)
		var tags []string
		if rawTags := strings.TrimSpace(r.Header.Get("X-Tags")); rawTags != "" {
			for _, t := range strings.Split(rawTags, ",") {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					tags = append(tags, trimmed)
				}
			}
		}
		title := r.Header.Get("X-Title")
		if title == "" {
			title = "Topic " + topic
		}
		msg := sim.PublishTopic(TopicMessage{
			Topic:      topic,
			Title:      title,
			Body:       strings.TrimSpace(string(bodyBytes)),
			Priority:   prio,
			Tags:       tags,
			CollapseID: r.Header.Get("X-Collapse-Id"),
			ExpiresAt:  exp,
		})
		writeJSON(w, http.StatusCreated, msg)
	})

	mux.HandleFunc("GET /topics/{topic}/sse", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		topic := r.PathValue("topic")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		ch, unsub := sim.SubscribeTopic(topic)
		defer unsub()

		_, _ = fmt.Fprint(w, ": topic-connected\n\n")
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				b, _ := json.Marshal(msg)
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
				flusher.Flush()
			}
		}
	})

	// Embedded Local NIP-01 WebSocket Relay (/relay)
	mux.HandleFunc("GET /relay", func(w http.ResponseWriter, r *http.Request) {
		conn, err := wsUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var frame []json.RawMessage
			if err := json.Unmarshal(msg, &frame); err != nil || len(frame) < 2 {
				continue
			}
			var verb string
			_ = json.Unmarshal(frame[0], &verb)
			switch verb {
			case "EVENT":
				var ev struct {
					ID     string `json:"id"`
					Pubkey string `json:"pubkey"`
					Kind   int    `json:"kind"`
				}
				if err := json.Unmarshal(frame[1], &ev); err == nil {
					sim.RecordRelayEvent(ev.ID, ev.Pubkey, ev.Kind)
					ack, _ := json.Marshal([]any{"OK", ev.ID, true, ""})
					_ = conn.WriteMessage(websocket.TextMessage, ack)
				}
			case "REQ":
				var subID string
				_ = json.Unmarshal(frame[1], &subID)
				eose, _ := json.Marshal([]any{"EOSE", subID})
				_ = conn.WriteMessage(websocket.TextMessage, eose)
			}
		}
	})

	return withCORS(mux)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Title, X-Priority, X-Tags, X-Collapse-Id, X-Expires-At")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
