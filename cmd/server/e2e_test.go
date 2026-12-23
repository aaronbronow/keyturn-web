package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aaronbronow/keyturn/internal/twoperson"
	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

var e2eB32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

func newE2EServer(t *testing.T) (*httptest.Server, *yamlchain.Store, twoperson.Config) {
	t.Helper()
	chainPath := filepath.Join(t.TempDir(), "chain.yaml")
	store := yamlchain.NewStore(chainPath)
	if _, err := store.Init("event: server_genesis\nservice: keyturn", "", nil); err != nil {
		t.Fatalf("init store: %v", err)
	}
	cfg := twoperson.DefaultConfig()
	engine := twoperson.NewEngine(store, cfg)
	broker, err := twoperson.StartBroker(engine, "")
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	t.Cleanup(func() {
		_ = broker.Close()
	})

	srv := httptest.NewServer(NewHandler(engine, store, broker, cfg, "", true))
	t.Cleanup(srv.Close)
	return srv, store, cfg
}

func dialCodeForTicket(t *testing.T, ticket twoperson.LockTicketResponse, step int64) string {
	t.Helper()
	idx := int(step - ticket.StartStep)
	if idx < 0 || idx >= len(ticket.PrefixSchedule) {
		t.Fatalf("step %d out of schedule range [start=%d, len=%d]", step, ticket.StartStep, len(ticket.PrefixSchedule))
	}
	seed, err := e2eB32NoPad.DecodeString(ticket.TOTPSeedB32)
	if err != nil {
		t.Fatalf("decode b32 seed: %v", err)
	}
	return fmt.Sprintf("%04d%s", ticket.PrefixSchedule[idx], twoperson.TOTPCode(seed, step))
}

func httpGetBytes(t *testing.T, url string, expectedStatus int) []byte {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", url, err)
	}
	if resp.StatusCode != expectedStatus {
		t.Fatalf("GET %s status = %d, want %d (body=%s)", url, resp.StatusCode, expectedStatus, string(body))
	}
	return body
}

func httpPostJSON(t *testing.T, url string, payload any, out any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal %s: %v", url, err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read POST %s: %v", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s status = %d, want 200 (body=%s)", url, resp.StatusCode, string(body))
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("decode POST %s: %v (body=%s)", url, err, string(body))
		}
	}
}

func subscribeSSE(t *testing.T, url string) (<-chan twoperson.SystemState, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatalf("new SSE request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("connect SSE %s: %v", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}

	ch := make(chan twoperson.SystemState, 32)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var st twoperson.SystemState
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &st); err == nil {
				select {
				case ch <- st:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	return ch, func() {
		cancel()
		_ = resp.Body.Close()
	}
}

func waitForSSEPhase(t *testing.T, ch <-chan twoperson.SystemState, phase string) twoperson.SystemState {
	t.Helper()
	deadline := time.After(4 * time.Second)
	for {
		select {
		case st, ok := <-ch:
			if !ok {
				t.Fatalf("SSE channel closed before reaching phase %s", phase)
			}
			if st.Phase == phase {
				return st
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE phase %s", phase)
		}
	}
}

func readMQTTDisplayMatching(t *testing.T, conn *websocket.Conn, match func(twoperson.DisplayCommand) bool) twoperson.DisplayCommand {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	for {
		_, frame, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read MQTT display frame: %v", err)
		}
		for offset := 0; offset < len(frame); {
			hdr := frame[offset]
			idx := offset + 1
			remLen := 0
			mult := 1
			for idx < len(frame) {
				b := frame[idx]
				idx++
				remLen += int(b&0x7f) * mult
				if b&0x80 == 0 {
					break
				}
				mult *= 128
			}
			pktEnd := idx + remLen
			if pktEnd > len(frame) {
				break
			}
			if hdr>>4 == 3 && idx+2 <= pktEnd {
				topicLen := int(binary.BigEndian.Uint16(frame[idx : idx+2]))
				payloadStart := idx + 2 + topicLen
				if (hdr & 0x06) != 0 {
					payloadStart += 2
				}
				if payloadStart < pktEnd {
					var cmd twoperson.DisplayCommand
					if err := json.Unmarshal(frame[payloadStart:pktEnd], &cmd); err == nil && match(cmd) {
						return cmd
					}
				}
			}
			offset = pktEnd
		}
	}
}

func TestWebSwitchboardFullE2E(t *testing.T) {
	srv, store, _ := newE2EServer(t)

	// 1. Verify HTML, static, redirect, healthz, and QR PNG routes.
	health := httpGetBytes(t, srv.URL+"/healthz", http.StatusOK)
	if !strings.Contains(string(health), `"ok":true`) {
		t.Fatalf("unexpected /healthz body: %s", string(health))
	}
	for _, route := range []string{"/", "/sim", "/booth/term-1", "/static/mqtt-ws.js"} {
		body := httpGetBytes(t, srv.URL+route, http.StatusOK)
		if len(body) == 0 {
			t.Fatalf("empty response for %s", route)
		}
	}

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	boothResp, err := noRedirectClient.Get(srv.URL + "/booth")
	if err != nil {
		t.Fatalf("GET /booth failed: %v", err)
	}
	_ = boothResp.Body.Close()
	if boothResp.StatusCode != http.StatusFound || boothResp.Header.Get("Location") != "/booth/term-1" {
		t.Fatalf("GET /booth = (%d, %q), want (302, /booth/term-1)", boothResp.StatusCode, boothResp.Header.Get("Location"))
	}

	qrPNG := httpGetBytes(t, srv.URL+"/qr.png", http.StatusOK)
	if !bytes.HasPrefix(qrPNG, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("/qr.png did not return PNG bytes")
	}
	httpGetBytes(t, srv.URL+"/api/qr-join.png", http.StatusBadRequest)
	joinPNG := httpGetBytes(t, srv.URL+"/api/qr-join.png?token=abc", http.StatusOK)
	if !bytes.HasPrefix(joinPNG, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("/api/qr-join.png did not return PNG bytes")
	}

	// 2. Open SSE stream and confirm initial IDLE snapshot.
	sseCh, cancelSSE := subscribeSSE(t, srv.URL+"/api/events")
	defer cancelSSE()
	waitForSSEPhase(t, sseCh, twoperson.PhaseIDLE)

	// 3. Create & claim a carried lock over HTTP API.
	var hostTicket, partnerTicket twoperson.LockTicketResponse
	httpPostJSON(t, srv.URL+"/api/locks", map[string]string{"actor": "Alice"}, &hostTicket)
	if hostTicket.JoinToken == "" || len(hostTicket.PrefixSchedule) == 0 {
		t.Fatalf("invalid host ticket: %+v", hostTicket)
	}
	httpGetBytes(t, srv.URL+"/join/"+hostTicket.JoinToken, http.StatusOK)

	httpPostJSON(t, srv.URL+"/api/locks/claim", map[string]string{
		"token": hostTicket.JoinToken,
		"actor": "Bob",
	}, &partnerTicket)

	// 4. Read terminal secrets from /api/sim-config.
	var simCfg struct {
		Terminals map[string]string `json:"terminals"`
	}
	if err := json.Unmarshal(httpGetBytes(t, srv.URL+"/api/sim-config", http.StatusOK), &simCfg); err != nil {
		t.Fatalf("decode /api/sim-config: %v", err)
	}
	if simCfg.Terminals["term-1"] == "" || simCfg.Terminals["term-3"] == "" {
		t.Fatalf("missing terminal secrets in /api/sim-config: %+v", simCfg.Terminals)
	}

	// 5. Connect MQTT-over-WS client to /mqtt.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/mqtt"
	dialer := websocket.Dialer{Subprotocols: []string{"mqtt"}}
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial /mqtt: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.BinaryMessage, mqttConnectPacket("e2e-web-client")); err != nil {
		t.Fatal(err)
	}
	if _, connack, err := conn.ReadMessage(); err != nil || len(connack) < 4 || connack[0]>>4 != 2 {
		t.Fatalf("expected CONNACK, got err=%v bytes=%v", err, connack)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, mqttSubscribePacket(1, "yc/term/+/display")); err != nil {
		t.Fatal(err)
	}
	if _, suback, err := conn.ReadMessage(); err != nil || len(suback) < 5 || suback[0]>>4 != 9 {
		t.Fatalf("expected SUBACK, got err=%v bytes=%v", err, suback)
	}

	// 6. Dial Alice at term-1 -> RINGING over MQTT display & SSE.
	step := time.Now().UTC().Unix() / twoperson.TOTPStepSeconds
	numA := dialCodeForTicket(t, hostTicket, step)
	numB := dialCodeForTicket(t, partnerTicket, step)

	ts := time.Now().Unix()
	p1, _ := json.Marshal(map[string]any{
		"code": numA,
		"ts":   ts,
		"sig":  twoperson.SignTerminalInput(simCfg.Terminals["term-1"], "term-1", numA, ts),
	})
	if err := conn.WriteMessage(websocket.BinaryMessage, mqttPublishPacket("yc/term/term-1/input", p1)); err != nil {
		t.Fatal(err)
	}

	ringCmd := readMQTTDisplayMatching(t, conn, func(c twoperson.DisplayCommand) bool {
		return c.Text == "rIng" && c.Phase == twoperson.PhaseRinging
	})
	if ringCmd.Phase != twoperson.PhaseRinging {
		t.Fatalf("unexpected ring cmd: %+v", ringCmd)
	}
	waitForSSEPhase(t, sseCh, twoperson.PhaseRinging)

	// 7. Dial Bob at term-3 -> CONNECTED over MQTT display & SSE.
	p2, _ := json.Marshal(map[string]any{
		"code": numB,
		"ts":   ts + 1,
		"sig":  twoperson.SignTerminalInput(simCfg.Terminals["term-3"], "term-3", numB, ts+1),
	})
	if err := conn.WriteMessage(websocket.BinaryMessage, mqttPublishPacket("yc/term/term-3/input", p2)); err != nil {
		t.Fatal(err)
	}

	connCmd := readMQTTDisplayMatching(t, conn, func(c twoperson.DisplayCommand) bool {
		return c.Text == "CnnCt" && c.Phase == twoperson.PhaseConnected
	})
	if connCmd.RoomID == "" {
		t.Fatalf("expected non-empty RoomID on CnnCt, got %+v", connCmd)
	}
	connState := waitForSSEPhase(t, sseCh, twoperson.PhaseConnected)
	if len(connState.ActiveCalls) != 1 {
		t.Fatalf("expected 1 active call in SSE state, got %+v", connState.ActiveCalls)
	}

	// 8. End call over HTTP and assert READY phase.
	var endedState twoperson.SystemState
	httpPostJSON(t, srv.URL+"/api/calls/end", map[string]string{"room_id": connCmd.RoomID}, &endedState)
	if endedState.Phase != twoperson.PhaseReady {
		t.Fatalf("expected READY after /api/calls/end, got %+v", endedState)
	}

	// 9. Verify chain.yaml secrecy and cryptographic integrity.
	rawChain := string(httpGetBytes(t, srv.URL+"/api/chain", http.StatusOK))
	for _, secret := range []string{hostTicket.TOTPSeedB32, partnerTicket.TOTPSeedB32, numA, numB} {
		if strings.Contains(rawChain, secret) {
			t.Fatalf("secret %q leaked into /api/chain", secret)
		}
	}
	report, err := store.Verify()
	if err != nil || !report.Valid {
		t.Fatalf("store.Verify() failed: err=%v report=%+v", err, report)
	}

	var statusResp struct {
		Valid bool                  `json:"valid"`
		State twoperson.SystemState `json:"state"`
	}
	if err := json.Unmarshal(httpGetBytes(t, srv.URL+"/api/status", http.StatusOK), &statusResp); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if !statusResp.Valid || statusResp.State.Phase != twoperson.PhaseReady {
		t.Fatalf("unexpected /api/status: %+v", statusResp)
	}
}

func TestWebTamperAndResetE2E(t *testing.T) {
	srv, _, _ := newE2EServer(t)

	var hostTicket twoperson.LockTicketResponse
	httpPostJSON(t, srv.URL+"/api/locks", map[string]string{"actor": "Alice"}, &hostTicket)
	httpPostJSON(t, srv.URL+"/api/locks/claim", map[string]string{
		"token": hostTicket.JoinToken,
		"actor": "Bob",
	}, nil)

	var tamperedState twoperson.SystemState
	httpPostJSON(t, srv.URL+"/api/demo/tamper", map[string]any{}, &tamperedState)
	if tamperedState.ChainValid || tamperedState.Phase != twoperson.PhaseTampered {
		t.Fatalf("expected TAMPERED state, got %+v", tamperedState)
	}

	var statusAfterTamper struct {
		Valid bool                  `json:"valid"`
		State twoperson.SystemState `json:"state"`
	}
	if err := json.Unmarshal(httpGetBytes(t, srv.URL+"/api/status", http.StatusOK), &statusAfterTamper); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if statusAfterTamper.Valid || statusAfterTamper.State.Phase != twoperson.PhaseTampered {
		t.Fatalf("expected invalid TAMPERED status, got %+v", statusAfterTamper)
	}

	var resetState twoperson.SystemState
	httpPostJSON(t, srv.URL+"/api/demo/reset", map[string]any{}, &resetState)
	if !resetState.ChainValid || resetState.Phase != twoperson.PhaseIDLE {
		t.Fatalf("expected clean IDLE state after reset, got %+v", resetState)
	}

	var statusAfterReset struct {
		Valid bool                  `json:"valid"`
		State twoperson.SystemState `json:"state"`
	}
	if err := json.Unmarshal(httpGetBytes(t, srv.URL+"/api/status", http.StatusOK), &statusAfterReset); err != nil {
		t.Fatalf("decode /api/status after reset: %v", err)
	}
	if !statusAfterReset.Valid || statusAfterReset.State.Phase != twoperson.PhaseIDLE {
		t.Fatalf("expected valid IDLE status after reset, got %+v", statusAfterReset)
	}
}

func mqttEncodeStr(s string) []byte {
	out := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(out[:2], uint16(len(s)))
	copy(out[2:], s)
	return out
}

func mqttFrame(header byte, body []byte) []byte {
	var rem []byte
	x := len(body)
	for {
		d := byte(x % 128)
		x /= 128
		if x > 0 {
			d |= 0x80
		}
		rem = append(rem, d)
		if x == 0 {
			break
		}
	}
	out := make([]byte, 0, 1+len(rem)+len(body))
	out = append(out, header)
	out = append(out, rem...)
	out = append(out, body...)
	return out
}

func mqttConnectPacket(clientID string) []byte {
	var body []byte
	body = append(body, mqttEncodeStr("MQTT")...)
	body = append(body, 4, 0x02, 0, 30)
	body = append(body, mqttEncodeStr(clientID)...)
	return mqttFrame(0x10, body)
}

func mqttSubscribePacket(pktID uint16, filter string) []byte {
	var body []byte
	id := make([]byte, 2)
	binary.BigEndian.PutUint16(id, pktID)
	body = append(body, id...)
	body = append(body, mqttEncodeStr(filter)...)
	body = append(body, 0x00)
	return mqttFrame(0x82, body)
}

func mqttPublishPacket(topic string, payload []byte) []byte {
	var body []byte
	body = append(body, mqttEncodeStr(topic)...)
	body = append(body, payload...)
	return mqttFrame(0x30, body)
}
