package twoperson

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

func newTestEngine(t *testing.T) (*Engine, *yamlchain.Store, Config) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "chain.yaml")
	store := yamlchain.NewStore(p)
	if _, err := store.Init("event: server_genesis\nservice: keyturn", "", nil); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	eng := NewEngine(store, cfg)
	return eng, store, cfg
}

func dialNumberForTicket(t *testing.T, ticket LockTicketResponse, step int64) string {
	t.Helper()
	idx := int(step - ticket.StartStep)
	if idx < 0 || idx >= len(ticket.PrefixSchedule) {
		t.Fatalf("step %d out of schedule range [start=%d, len=%d]", step, ticket.StartStep, len(ticket.PrefixSchedule))
	}
	seed, err := b32NoPad.DecodeString(ticket.TOTPSeedB32)
	if err != nil {
		t.Fatalf("decode b32 seed: %v", err)
	}
	return fmt.Sprintf("%04d%s", ticket.PrefixSchedule[idx], TOTPCode(seed, step))
}

func TestBijectivePrefixAll10000Slots(t *testing.T) {
	epochKey := "test-epoch-key"
	for _, step := range []int64{0, 58875945, 58875946, 99999999} {
		seen := make(map[int]int, PrefixModulus)
		for slot := range PrefixModulus {
			shown := MaskSlot(epochKey, slot, step)
			if shown < 0 || shown >= PrefixModulus {
				t.Fatalf("step %d slot %d: out-of-range shown %d", step, slot, shown)
			}
			if prev, dup := seen[shown]; dup {
				t.Fatalf("step %d: collision on shown=%d between slot %d and %d", step, shown, prev, slot)
			}
			seen[shown] = slot

			recovered := UnmaskSlot(epochKey, shown, step)
			if recovered != slot {
				t.Fatalf("step %d: unmask(%d) = %d, want %d", step, shown, recovered, slot)
			}
		}
	}
}

func TestRFC6238TOTPVector(t *testing.T) {
	// Official RFC 6238 Appendix B SHA-1 test seed: "12345678901234567890"
	secret := []byte("12345678901234567890")
	cases := []struct {
		unixSec int64
		want    string
	}{
		{59, "287082"},
		{1111111109, "081804"},
	}
	for _, tc := range cases {
		got := TOTPCode(secret, tc.unixSec/TOTPStepSeconds)
		if got != tc.want {
			t.Fatalf("t=%d: got %s, want %s", tc.unixSec, got, tc.want)
		}
	}
}

func TestSwitchboardCarriedLockAndReconnect(t *testing.T) {
	eng, store, cfg := newTestEngine(t)
	// Start 25s into a 30s TOTP bucket so +10s crosses into the next bucket within DialWindow (30s).
	base := time.Now().UTC().Truncate(30 * time.Second).Add(25 * time.Second)
	now := base
	eng.nowFn = func() time.Time { return now }

	hostTicket, err := eng.CreateLock("AAA")
	if err != nil {
		t.Fatalf("CreateLock failed: %v", err)
	}
	partnerTicket, err := eng.ClaimLock(hostTicket.JoinToken, "BBB")
	if err != nil {
		t.Fatalf("ClaimLock failed: %v", err)
	}

	step := now.Unix() / TOTPStepSeconds
	numA := dialNumberForTicket(t, hostTicket, step)
	numB := dialNumberForTicket(t, partnerTicket, step)

	// Verify secrets and dialed numbers never appear in chain.yaml.
	rawChain, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, secretStr := range []string{hostTicket.TOTPSeedB32, partnerTicket.TOTPSeedB32, numA, numB} {
		if strings.Contains(string(rawChain), secretStr) {
			t.Fatalf("secret %q leaked into chain.yaml!", secretStr)
		}
	}

	// 1. Host A dials at term-1 -> RINGING.
	ts := now.Unix()
	dec1, err := eng.SubmitDial("term-1", numA, ts, SignTerminalInput(cfg.TerminalSecrets["term-1"], "term-1", numA, ts))
	if err != nil || !dec1.Accepted || dec1.Connected || dec1.DisplayText != "rIng" {
		t.Fatalf("expected rIng on term-1, got dec=%+v err=%v", dec1, err)
	}

	// 2. Replaying the exact same number on term-2 in the same 30s step -> rejected USED.
	decReplay, err := eng.SubmitDial("term-2", numA, ts+1, SignTerminalInput(cfg.TerminalSecrets["term-2"], "term-2", numA, ts+1))
	if err != nil || decReplay.Accepted || decReplay.DisplayText != "USED" {
		t.Fatalf("expected USED replay rejection, got dec=%+v err=%v", decReplay, err)
	}

	// 3. Partner B tries dialing at the SAME booth (term-1) -> rejected dUP-t.
	decDupT, err := eng.SubmitDial("term-1", numB, ts+2, SignTerminalInput(cfg.TerminalSecrets["term-1"], "term-1", numB, ts+2))
	if err != nil || decDupT.Accepted || decDupT.DisplayText != "dUP-t" {
		t.Fatalf("expected dUP-t, got dec=%+v err=%v", decDupT, err)
	}

	// 4. Partner B dials at term-3 -> CONNECTED!
	decConn, err := eng.SubmitDial("term-3", numB, ts+3, SignTerminalInput(cfg.TerminalSecrets["term-3"], "term-3", numB, ts+3))
	if err != nil || !decConn.Accepted || !decConn.Connected || decConn.DisplayText != "CnnCt" {
		t.Fatalf("expected CnnCt, got dec=%+v err=%v", decConn, err)
	}
	if decConn.State.Phase != PhaseConnected || len(decConn.State.ActiveCalls) != 1 {
		t.Fatalf("expected active call in state, got %+v", decConn.State)
	}

	// 5. Hang up from term-1.
	decHangup, err := eng.SubmitDial("term-1", "HANGUP", ts+4, SignTerminalInput(cfg.TerminalSecrets["term-1"], "term-1", "HANGUP", ts+4))
	if err != nil || !decHangup.Accepted || decHangup.State.Phase != PhaseReady {
		t.Fatalf("expected READY after hangup, got dec=%+v err=%v", decHangup, err)
	}

	// 6. Advance +10s into the next 30s TOTP bucket -> brand new numbers -> test dUP-U & reconnect!
	now = base.Add(10 * time.Second)
	nextStep := now.Unix() / TOTPStepSeconds
	numA2 := dialNumberForTicket(t, hostTicket, nextStep)
	numB2 := dialNumberForTicket(t, partnerTicket, nextStep)
	if numA2 == numA || numB2 == numB {
		t.Fatalf("expected rotated 10-digit numbers after crossing 30s boundary")
	}

	ts2 := now.Unix()
	if dec, err := eng.SubmitDial("term-2", numA2, ts2, SignTerminalInput(cfg.TerminalSecrets["term-2"], "term-2", numA2, ts2)); err != nil || !dec.Accepted {
		t.Fatalf("reconnect dial 1 failed: dec=%+v err=%v", dec, err)
	}

	// Same user (Host A) dials their *next* step number (within +1 skew) on term-4 while term-2 is ringing -> rejected dUP-U.
	numA3 := dialNumberForTicket(t, hostTicket, nextStep+1)
	ts3 := now.Unix()
	decDupU, err := eng.SubmitDial("term-4", numA3, ts3, SignTerminalInput(cfg.TerminalSecrets["term-4"], "term-4", numA3, ts3))
	if err != nil || decDupU.Accepted || decDupU.DisplayText != "dUP-U" {
		t.Fatalf("expected dUP-U when same user dials rotated code on term-4, got dec=%+v err=%v", decDupU, err)
	}

	// Partner B dials on term-4 -> CONNECTED again on a new room!
	decConn2, err := eng.SubmitDial("term-4", numB2, ts3+1, SignTerminalInput(cfg.TerminalSecrets["term-4"], "term-4", numB2, ts3+1))
	if err != nil || !decConn2.Connected || decConn2.DisplayText != "CnnCt" {
		t.Fatalf("reconnect dial 2 failed: dec=%+v err=%v", decConn2, err)
	}

	report, err := store.Verify()
	if err != nil || !report.Valid {
		t.Fatalf("chain failed verification: err=%v report=%+v", err, report)
	}
}

func TestTamperBlocksSwitchboard(t *testing.T) {
	eng, _, cfg := newTestEngine(t)

	hostTicket, err := eng.CreateLock("AAA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ClaimLock(hostTicket.JoinToken, "BBB"); err != nil {
		t.Fatal(err)
	}

	st, err := eng.TamperDemo()
	if err != nil {
		t.Fatal(err)
	}
	if st.ChainValid || st.Phase != PhaseTampered {
		t.Fatalf("expected TAMPERED state, got %+v", st)
	}

	step := time.Now().UTC().Unix() / TOTPStepSeconds
	numA := dialNumberForTicket(t, hostTicket, step)
	ts := time.Now().Unix()
	dec, err := eng.SubmitDial("term-1", numA, ts, SignTerminalInput(cfg.TerminalSecrets["term-1"], "term-1", numA, ts))
	if err == nil || dec.DisplayText != "tAnP" {
		t.Fatalf("expected tAnP tamper lockout, got dec=%+v err=%v", dec, err)
	}

	resetState, err := eng.ResetChain()
	if err != nil {
		t.Fatal(err)
	}
	if !resetState.ChainValid || resetState.Phase != PhaseIDLE {
		t.Fatalf("expected clean IDLE state after reset, got %+v", resetState)
	}
}

func TestMQTTOverWebSocketSwitchboardE2E(t *testing.T) {
	eng, store, cfg := newTestEngine(t)
	broker, err := StartBroker(eng, "")
	if err != nil {
		t.Fatalf("StartBroker failed: %v", err)
	}
	defer broker.Close()

	mux := http.NewServeMux()
	mux.Handle("/mqtt", broker.WSProxyHandler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/mqtt"
	dialer := websocket.Dialer{Subprotocols: []string{"mqtt"}}
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial /mqtt ws failed: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.BinaryMessage, mqttConnectPacket("test-ws-switchboard")); err != nil {
		t.Fatal(err)
	}
	_, connack, err := conn.ReadMessage()
	if err != nil || len(connack) < 4 || connack[0]>>4 != 2 {
		t.Fatalf("expected CONNACK, got err=%v bytes=%v", err, connack)
	}

	if err := conn.WriteMessage(websocket.BinaryMessage, mqttSubscribePacket(1, "yc/term/+/display")); err != nil {
		t.Fatal(err)
	}
	_, suback, err := conn.ReadMessage()
	if err != nil || len(suback) < 5 || suback[0]>>4 != 9 {
		t.Fatalf("expected SUBACK, got err=%v bytes=%v", err, suback)
	}

	hostTicket, err := eng.CreateLock("AAA")
	if err != nil {
		t.Fatal(err)
	}
	partnerTicket, err := eng.ClaimLock(hostTicket.JoinToken, "BBB")
	if err != nil {
		t.Fatal(err)
	}

	step := time.Now().UTC().Unix() / TOTPStepSeconds
	numA := dialNumberForTicket(t, hostTicket, step)
	numB := dialNumberForTicket(t, partnerTicket, step)

	ts := time.Now().Unix()
	p1, _ := json.Marshal(terminalInputPayload{
		Code: numA,
		TS:   ts,
		Sig:  SignTerminalInput(cfg.TerminalSecrets["term-1"], "term-1", numA, ts),
	})
	if err := conn.WriteMessage(websocket.BinaryMessage, mqttPublishPacket("yc/term/term-1/input", p1)); err != nil {
		t.Fatal(err)
	}

	time.Sleep(80 * time.Millisecond)

	p2, _ := json.Marshal(terminalInputPayload{
		Code: numB,
		TS:   ts + 1,
		Sig:  SignTerminalInput(cfg.TerminalSecrets["term-3"], "term-3", numB, ts+1),
	})
	if err := conn.WriteMessage(websocket.BinaryMessage, mqttPublishPacket("yc/term/term-3/input", p2)); err != nil {
		t.Fatal(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	sawConnect := false
	for !sawConnect {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("did not receive CnnCt display publish over /mqtt WS: %v", err)
		}
		if strings.Contains(string(msg), `"CnnCt"`) {
			sawConnect = true
		}
	}

	report, err := store.Verify()
	if err != nil || !report.Valid {
		t.Fatalf("chain invalid after MQTT-WS switchboard call: err=%v report=%+v", err, report)
	}
}

func TestMQTTRTCSignalingRelay(t *testing.T) {
	eng, _, _ := newTestEngine(t)
	broker, err := StartBroker(eng, "")
	if err != nil {
		t.Fatalf("StartBroker failed: %v", err)
	}
	defer broker.Close()

	mux := http.NewServeMux()
	mux.Handle("/mqtt", broker.WSProxyHandler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/mqtt"
	dialer := websocket.Dialer{Subprotocols: []string{"mqtt"}}

	connA, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial A: %v", err)
	}
	defer connA.Close()

	connB, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial B: %v", err)
	}
	defer connB.Close()

	for _, pair := range []struct {
		c  *websocket.Conn
		id string
	}{{connA, "rtc-a"}, {connB, "rtc-b"}} {
		if err := pair.c.WriteMessage(websocket.BinaryMessage, mqttConnectPacket(pair.id)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pair.c.ReadMessage(); err != nil {
			t.Fatal(err)
		}
	}

	if err := connB.WriteMessage(websocket.BinaryMessage, mqttSubscribePacket(1, "yc/rtc/room_abc/+")); err != nil {
		t.Fatal(err)
	}
	if _, suback, err := connB.ReadMessage(); err != nil || len(suback) < 5 || suback[0]>>4 != 9 {
		t.Fatalf("expected SUBACK on B, got err=%v", err)
	}

	// Publish a ~4 KB mock SDP offer from A to B.
	bigSDP := strings.Repeat("a=candidate:123456 1 udp 2122260223 192.168.1.10 54321 typ host\r\n", 60)
	offerJSON, _ := json.Marshal(map[string]any{
		"from": "term-1",
		"type": "offer",
		"sdp":  map[string]string{"type": "offer", "sdp": bigSDP},
	})
	if err := connA.WriteMessage(websocket.BinaryMessage, mqttPublishPacket("yc/rtc/room_abc/term-1", offerJSON)); err != nil {
		t.Fatal(err)
	}

	_ = connB.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, msg, err := connB.ReadMessage()
	if err != nil {
		t.Fatalf("B did not receive RTC SDP relay: %v", err)
	}
	if !strings.Contains(string(msg), "192.168.1.10") || len(msg) < 3500 {
		t.Fatalf("relayed SDP truncated or missing: len=%d", len(msg))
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
