package nodesim

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aaronbronow/keyturn/internal/twoperson"
)

func TestNodeSimEndToEndWorkflows(t *testing.T) {
	sim, err := NewSimulator(Config{
		DataDir:   t.TempDir(),
		NodeLabel: "Test NodeSim",
	})
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	defer sim.StopRunner()

	ts := httptest.NewServer(NewHandler(sim))
	defer ts.Close()

	// 1. Mobile UI renders cleanly and contains no banned copy.
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	var uiBuf bytes.Buffer
	_, _ = uiBuf.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", resp.StatusCode)
	}
	lowerUI := strings.ToLower(uiBuf.String())
	for _, banned := range []string{"sovereign", "crypto", "blockchain"} {
		if strings.Contains(lowerUI, banned) {
			t.Fatalf("UI contains banned word %q", banned)
		}
	}

	// 1b. Guided Feasibility Demo UI (/demo) & block tail proof API render cleanly with no banned copy.
	demoResp, err := http.Get(ts.URL + "/demo")
	if err != nil {
		t.Fatalf("GET /demo: %v", err)
	}
	var demoBuf bytes.Buffer
	_, _ = demoBuf.ReadFrom(demoResp.Body)
	demoResp.Body.Close()
	if demoResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /demo status=%d", demoResp.StatusCode)
	}
	lowerDemo := strings.ToLower(demoBuf.String())
	for _, banned := range []string{"sovereign", "crypto", "blockchain"} {
		if strings.Contains(lowerDemo, banned) {
			t.Fatalf("/demo contains banned word %q", banned)
		}
	}
	tailResp, err := http.Get(ts.URL + "/api/sim/blocks/tail?n=3")
	if err != nil {
		t.Fatalf("GET /api/sim/blocks/tail: %v", err)
	}
	tailResp.Body.Close()
	if tailResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/sim/blocks/tail status=%d", tailResp.StatusCode)
	}

	// 2. Switchboard /api/locks compatibility for current Android prod app.
	lockResp, err := http.Post(ts.URL+"/api/locks", "application/json", strings.NewReader(`{"actor":"Pixel9"}`))
	if err != nil {
		t.Fatalf("POST /api/locks: %v", err)
	}
	defer lockResp.Body.Close()
	if lockResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/locks status=%d", lockResp.StatusCode)
	}
	var ticket map[string]any
	if err := json.NewDecoder(lockResp.Body).Decode(&ticket); err != nil {
		t.Fatalf("decode lock ticket: %v", err)
	}
	if ticket["totp_seed_b32"] == "" || ticket["lock_id"] == "" {
		t.Fatalf("incomplete lock ticket: %+v", ticket)
	}

	// 3. Trigger 2FA approval -> fetch pending -> submit verdict round-trip.
	ap, err := sim.TriggerApproval("2fa", "infra-helper", "secrets.fetch", "prod/key", 120)
	if err != nil {
		t.Fatalf("TriggerApproval: %v", err)
	}
	pending := sim.PendingApprovals()
	if len(pending) != 1 || pending[0].RequestID != ap.RequestID {
		t.Fatalf("expected 1 pending approval, got %+v", pending)
	}

	verdictBody, _ := json.Marshal(map[string]any{
		"request_id":    ap.RequestID,
		"decision":      "allow",
		"signer_pubkey": sim.nodeSigner.PublicKey,
		"signer_sig":    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
		"decided_at":    ap.CreatedAtEpochSec + 1,
	})
	vResp, err := http.Post(ts.URL+"/api/2fa/verdict", "application/json", bytes.NewReader(verdictBody))
	if err != nil {
		t.Fatalf("POST /api/2fa/verdict: %v", err)
	}
	defer vResp.Body.Close()
	if vResp.StatusCode != http.StatusOK {
		t.Fatalf("verdict status=%d", vResp.StatusCode)
	}
	if len(sim.PendingApprovals()) != 0 {
		t.Fatalf("expected 0 pending approvals after verdict")
	}

	// 4. Multi-Key 2-of-2 Unlock -> virtual key #1 + mobile key #2 -> committed!
	ev, err := sim.OpenMultiKeyEvent("unlock/rack-01", "Unlock rack", 2, nil, 45_000, 6, true, 0)
	if err != nil {
		t.Fatalf("OpenMultiKeyEvent: %v", err)
	}
	if ev.State != "awaiting_keys" || len(ev.Turns) != 1 {
		t.Fatalf("expected awaiting_keys with 1 turn, got state=%s turns=%d", ev.State, len(ev.Turns))
	}
	ev2, err := sim.ExternalTurnEvent(ev.EventID, "mobile-pixel9", "unlock", "")
	if err != nil {
		t.Fatalf("ExternalTurnEvent: %v", err)
	}
	if ev2.State != "committed" || ev2.QuorumID == "" {
		t.Fatalf("expected committed with quorum_id, got state=%s quorum=%s", ev2.State, ev2.QuorumID)
	}

	// 5. Delta API returns blocks and detects hash mismatch with 409 Conflict.
	deltaResp, err := http.Get(ts.URL + "/chains/unlock/rack-01/delta?since_index=0&since_hash=deadbeef")
	if err != nil {
		t.Fatalf("GET delta: %v", err)
	}
	deltaResp.Body.Close()
	if deltaResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on bad since_hash, got %d", deltaResp.StatusCode)
	}

	// 6. Embedded local Nostr WebSocket relay responds with OK.
	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/relay"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial /relay: %v", err)
	}
	defer conn.Close()
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`["EVENT",{"id":"abc123","pubkey":"deadbeef","kind":24133}]`)); err != nil {
		t.Fatalf("write WS: %v", err)
	}
	_, ack, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read WS ack: %v", err)
	}
	if !strings.Contains(string(ack), `"OK"`) || !strings.Contains(string(ack), `"abc123"`) {
		t.Fatalf("unexpected relay ack: %s", string(ack))
	}

	// 7. Verify live 6-digit TOTP and 10-digit Keyturn rotating OTP authentication + rejection.
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(sim.totpSecretB32)
	if err != nil {
		t.Fatalf("decode totp secret: %v", err)
	}
	step := time.Now().UTC().Unix() / twoperson.TOTPStepSeconds
	totp6 := twoperson.TOTPCode(secret, step)
	prefix4 := twoperson.MaskSlot(sim.epochKey, 42, step)
	pretty10, _ := twoperson.FormatPhone10(prefix4, totp6)

	for _, code := range []string{totp6, pretty10} {
		otpResp, err := http.Post(ts.URL+"/api/sim/verify-otp", "application/json", strings.NewReader(fmt.Sprintf(`{"code":%q}`, code)))
		if err != nil {
			t.Fatalf("POST /api/sim/verify-otp (%s): %v", code, err)
		}
		otpResp.Body.Close()
		if otpResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK for valid code %q, got %d", code, otpResp.StatusCode)
		}
	}
	badResp, err := http.Post(ts.URL+"/api/sim/verify-otp", "application/json", strings.NewReader(`{"code":"000000"}`))
	if err != nil {
		t.Fatalf("POST /api/sim/verify-otp bad: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid OTP, got %d", badResp.StatusCode)
	}

	// 8. Chain remains cryptographically valid across all operations.
	snap := sim.Snapshot()
	if !snap.ChainHealthy {
		t.Fatalf("expected healthy chain, got reason=%s", snap.ChainReason)
	}
}
