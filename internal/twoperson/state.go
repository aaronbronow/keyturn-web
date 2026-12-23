package twoperson

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

const (
	PhaseIDLE      = "IDLE"
	PhaseReady     = "READY"
	PhaseRinging   = "RINGING"
	PhaseConnected = "CONNECTED"
	PhaseTampered  = "TAMPERED"
)

// Config controls the rotating phone-number switchboard windows and secrets.
type Config struct {
	DialWindow        time.Duration
	DialMaxBlockDelta int
	EpochKey          string
	TerminalSecrets   map[string]string
}

// DefaultConfig returns sensible defaults for the 4-booth switchboard demo.
func DefaultConfig() Config {
	return Config{
		DialWindow:        30 * time.Second,
		DialMaxBlockDelta: 8,
		EpochKey:          "dev-yaml-chain-epoch-key",
		TerminalSecrets: map[string]string{
			"term-1": "dev-term-1-secret",
			"term-2": "dev-term-2-secret",
			"term-3": "dev-term-3-secret",
			"term-4": "dev-term-4-secret",
		},
	}
}

// LockInfo describes a paired shared lock registered on-chain.
type LockInfo struct {
	LockID       string `json:"lock_id"`
	Slots        [2]int `json:"slots"`
	ClaimedSlots int    `json:"claimed_slots"`
	CreatedBlock int    `json:"created_block"`
}

// PendingDial represents a first booth dial waiting for its partner within DialWindow.
type PendingDial struct {
	LockID     string    `json:"lock_id"`
	Slot       int       `json:"slot"`
	TerminalID string    `json:"terminal_id"`
	BlockIndex int       `json:"block_index"`
	TOTPStep   int64     `json:"totp_step"`
	Timestamp  time.Time `json:"timestamp"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// ActiveCall represents an open telepresence/portal connection between two booths.
type ActiveCall struct {
	RoomID         string    `json:"room_id"`
	LockID         string    `json:"lock_id"`
	Terminals      [2]string `json:"terminals"`
	Slots          [2]int    `json:"slots"`
	ConnectedBlock int       `json:"connected_block"`
	ConnectedAt    time.Time `json:"connected_at"`
}

// RevealInfo captures the "Big Reveal" math breakdown for the latest dial-in.
type RevealInfo struct {
	DialedPretty string    `json:"dialed_pretty"`
	Prefix4      string    `json:"prefix4"`
	TOTP6        string    `json:"totp6"`
	TOTPStep     int64     `json:"totp_step"`
	UnmaskedSlot int       `json:"unmasked_slot"`
	LockID       string    `json:"lock_id"`
	TerminalID   string    `json:"terminal_id"`
	Outcome      string    `json:"outcome"`
	Timestamp    time.Time `json:"timestamp"`
}

// SystemState is the derived event-sourced state of the switchboard.
type SystemState struct {
	Phase        string        `json:"phase"`
	ChainValid   bool          `json:"chain_valid"`
	TamperReason string        `json:"tamper_reason,omitempty"`
	BlockCount   int           `json:"block_count"`
	LastHash     string        `json:"last_hash,omitempty"`
	ActiveLocks  int           `json:"active_locks"`
	PendingDials []PendingDial `json:"pending_dials"`
	ActiveCalls  []ActiveCall  `json:"active_calls"`
	RecentCalls  []ActiveCall  `json:"recent_calls"`
	LastReveal   *RevealInfo   `json:"last_reveal,omitempty"`
}

// DisplayCommand is published to yc/term/<id>/display for ESP32s and /sim.
type DisplayCommand struct {
	Text         string `json:"text"`
	LED          string `json:"led"`
	Blink        bool   `json:"blink"`
	CountdownSec int    `json:"countdown_sec"`
	RoomID       string `json:"room_id,omitempty"`
	PeerTerminal string `json:"peer_terminal,omitempty"`
	LockID       string `json:"lock_id,omitempty"`
	Phase        string `json:"phase"`
	Message      string `json:"message,omitempty"`
}

// GenerateHexID generates a random lowercase hex identifier of bytesLen bytes.
func GenerateHexID(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SignTerminalInput produces the HMAC-SHA256 hex signature for a terminal keypad payload.
func SignTerminalInput(secret, terminalID, code string, ts int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%s:%s:%d", terminalID, code, ts)))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyTerminalInput verifies a terminal keypad payload signature in constant time.
func VerifyTerminalInput(secret, terminalID, code string, ts int64, sig string) bool {
	if secret == "" || sig == "" {
		return false
	}
	expected := SignTerminalInput(secret, terminalID, code, ts)
	return hmac.Equal([]byte(strings.ToLower(expected)), []byte(strings.ToLower(sig)))
}

// NormalizeActor sanitizes an actor label into uppercase [A-Z0-9_-], max 12 chars.
func NormalizeActor(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
		if b.Len() >= 12 {
			break
		}
	}
	if b.Len() == 0 {
		return "ANON"
	}
	return b.String()
}

// DeriveState reduces a slice of verified blocks into the switchboard SystemState
// and returns a set of "slot:step" keys already used on-chain for replay protection.
func DeriveState(blocks []yamlchain.Block, cfg Config, now time.Time) (SystemState, map[string]bool) {
	state := SystemState{
		Phase:        PhaseIDLE,
		ChainValid:   true,
		BlockCount:   len(blocks),
		PendingDials: []PendingDial{},
		ActiveCalls:  []ActiveCall{},
		RecentCalls:  []ActiveCall{},
	}
	usedSlotSteps := make(map[string]bool)
	if len(blocks) == 0 {
		return state, usedSlotSteps
	}

	tipIndex := blocks[len(blocks)-1].Index
	if h, ok := blocks[len(blocks)-1].Meta["meta_hash"].(string); ok {
		state.LastHash = h
	}

	locks := make(map[string]*LockInfo)
	pendingByLock := make(map[string]PendingDial)
	activeCallsByRoom := make(map[string]ActiveCall)
	var activeRoomOrder []string
	var recentCalls []ActiveCall

	for _, blk := range blocks {
		var payload map[string]any
		if err := yaml.Unmarshal([]byte(blk.DataRaw), &payload); err != nil || payload == nil {
			continue
		}
		eventType, _ := payload["event"].(string)
		blockTS := parseBlockTime(blk.Meta["timestamp"], now)

		switch eventType {
		case "lock_created":
			lockID, _ := payload["lock_id"].(string)
			slots := toIntSlice(payload["slots"])
			if lockID != "" && len(slots) == 2 {
				locks[lockID] = &LockInfo{
					LockID:       lockID,
					Slots:        [2]int{slots[0], slots[1]},
					ClaimedSlots: 1,
					CreatedBlock: blk.Index,
				}
			}

		case "slot_claimed":
			lockID, _ := payload["lock_id"].(string)
			if l, ok := locks[lockID]; ok && l.ClaimedSlots < 2 {
				l.ClaimedSlots = 2
			}

		case "dial_in":
			result, _ := payload["result"].(string)
			if result != "valid" {
				continue
			}
			lockID, _ := payload["lock_id"].(string)
			termID, _ := payload["terminal_id"].(string)
			slot, okSlot := toInt(payload["slot"])
			step, okStep := toInt64(payload["totp_step"])
			if !okSlot || !okStep || lockID == "" || termID == "" {
				continue
			}
			usedSlotSteps[fmt.Sprintf("%d:%d", slot, step)] = true

			expiresAt := blockTS.Add(cfg.DialWindow)
			if !now.After(expiresAt) && tipIndex-blk.Index <= cfg.DialMaxBlockDelta {
				pendingByLock[lockID] = PendingDial{
					LockID:     lockID,
					Slot:       slot,
					TerminalID: termID,
					BlockIndex: blk.Index,
					TOTPStep:   step,
					Timestamp:  blockTS,
					ExpiresAt:  expiresAt,
				}
			}

		case "call_connected":
			lockID, _ := payload["lock_id"].(string)
			roomID, _ := payload["room_id"].(string)
			slots := toIntSlice(payload["slots"])
			terms := toStringSlice(payload["terminals"])
			if step2, ok := toInt64(payload["second_totp_step"]); ok && len(slots) == 2 {
				usedSlotSteps[fmt.Sprintf("%d:%d", slots[1], step2)] = true
			}
			delete(pendingByLock, lockID)
			if roomID != "" && len(slots) == 2 && len(terms) == 2 {
				call := ActiveCall{
					RoomID:         roomID,
					LockID:         lockID,
					Terminals:      [2]string{terms[0], terms[1]},
					Slots:          [2]int{slots[0], slots[1]},
					ConnectedBlock: blk.Index,
					ConnectedAt:    blockTS,
				}
				activeCallsByRoom[roomID] = call
				activeRoomOrder = append(activeRoomOrder, roomID)
				recentCalls = append(recentCalls, call)
			}

		case "call_ended":
			roomID, _ := payload["room_id"].(string)
			delete(activeCallsByRoom, roomID)
		}
	}

	state.ActiveLocks = len(locks)
	for _, p := range pendingByLock {
		state.PendingDials = append(state.PendingDials, p)
	}
	for _, roomID := range activeRoomOrder {
		if c, ok := activeCallsByRoom[roomID]; ok {
			state.ActiveCalls = append(state.ActiveCalls, c)
		}
	}
	for i := len(recentCalls) - 1; i >= 0 && len(state.RecentCalls) < 5; i-- {
		state.RecentCalls = append(state.RecentCalls, recentCalls[i])
	}

	switch {
	case len(state.ActiveCalls) > 0:
		state.Phase = PhaseConnected
	case len(state.PendingDials) > 0:
		state.Phase = PhaseRinging
	case state.ActiveLocks > 0:
		state.Phase = PhaseReady
	default:
		state.Phase = PhaseIDLE
	}

	return state, usedSlotSteps
}

func parseBlockTime(v any, fallback time.Time) time.Time {
	s, ok := v.(string)
	if !ok || s == "" {
		return fallback
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	return fallback
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), float64(int(n)) == n
	default:
		return 0, false
	}
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		return int64(n), float64(int64(n)) == n
	default:
		return 0, false
	}
}

func toIntSlice(v any) []int {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]int, 0, len(arr))
	for _, item := range arr {
		if n, ok := toInt(item); ok {
			out = append(out, n)
		}
	}
	return out
}

func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
