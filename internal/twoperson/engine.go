package twoperson

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

// SlotSecret holds the off-chain TOTP seed for a single slot (never written to chain.yaml).
type SlotSecret struct {
	LockID  string
	Role    string // "A" or "B"
	Slot    int
	Seed    []byte
	SeedB32 string
	Claimed bool
}

// LockTicketResponse is returned to a guest phone when creating or claiming a shared lock.
type LockTicketResponse struct {
	LockID         string      `json:"lock_id"`
	Role           string      `json:"role"`
	Actor          string      `json:"actor"`
	TOTPSeedB32    string      `json:"totp_seed_b32"`
	StartStep      int64       `json:"start_step"`
	StepSeconds    int         `json:"step_seconds"`
	PrefixSchedule []int       `json:"prefix_schedule"`
	JoinToken      string      `json:"join_token,omitempty"`
	BlockIndex     int         `json:"block_index"`
	State          SystemState `json:"state"`
}

// DialDecision describes the result of a 10-digit keypad entry or HANGUP.
type DialDecision struct {
	Accepted    bool        `json:"accepted"`
	Connected   bool        `json:"connected"`
	DisplayText string      `json:"display_text"`
	Reason      string      `json:"reason,omitempty"`
	RoomID      string      `json:"room_id,omitempty"`
	State       SystemState `json:"state"`
}

// Engine coordinates chain writes, off-chain TOTP/prefix verification, SSE, and MQTT displays.
type Engine struct {
	store       *yamlchain.Store
	cfg         Config
	mu          sync.Mutex
	slots       map[int]*SlotSecret
	claimTokens map[string]*SlotSecret
	lastReveal  *RevealInfo
	sseSubs     map[chan SystemState]struct{}
	onDisplay   func(terminalID string, cmd DisplayCommand)
	nowFn       func() time.Time
}

// NewEngine creates a new switchboard Engine over store.
func NewEngine(store *yamlchain.Store, cfg Config) *Engine {
	return &Engine{
		store:       store,
		cfg:         cfg,
		slots:       make(map[int]*SlotSecret),
		claimTokens: make(map[string]*SlotSecret),
		sseSubs:     make(map[chan SystemState]struct{}),
		nowFn:       time.Now,
	}
}

// SetDisplayPublisher registers a callback for pushing display updates to terminals.
func (e *Engine) SetDisplayPublisher(fn func(terminalID string, cmd DisplayCommand)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onDisplay = fn
}

// SubscribeSSE registers a channel that receives SystemState snapshots on updates.
func (e *Engine) SubscribeSSE() (<-chan SystemState, func()) {
	ch := make(chan SystemState, 8)
	e.mu.Lock()
	e.sseSubs[ch] = struct{}{}
	e.mu.Unlock()

	cancel := func() {
		e.mu.Lock()
		if _, ok := e.sseSubs[ch]; ok {
			delete(e.sseSubs, ch)
			close(ch)
		}
		e.mu.Unlock()
	}
	return ch, cancel
}

// CurrentState verifies the chain and derives the current SystemState.
func (e *Engine) CurrentState() (SystemState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	state, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return SystemState{}, err
	}
	if !state.ChainValid {
		e.pushTamperDisplaysLocked()
	}
	return state, nil
}

// PublishIdleDisplays pushes the current derived state to all booths.
func (e *Engine) PublishIdleDisplays() {
	e.mu.Lock()
	defer e.mu.Unlock()

	state, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return
	}
	e.syncDisplaysLocked(state)
}

// CreateLock allocates two slots (A for host, B for partner via joinToken) and records lock_created.
func (e *Engine) CreateLock(actorRaw string) (LockTicketResponse, error) {
	actor := NormalizeActor(actorRaw)

	e.mu.Lock()
	defer e.mu.Unlock()

	state, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return LockTicketResponse{}, err
	}
	if !state.ChainValid {
		e.pushTamperDisplaysLocked()
		e.broadcastSSELocked(state)
		return LockTicketResponse{}, fmt.Errorf("chain verification failed: %s", state.TamperReason)
	}

	slotA, err := e.allocFreeSlotLocked(-1)
	if err != nil {
		return LockTicketResponse{}, err
	}
	slotB, err := e.allocFreeSlotLocked(slotA)
	if err != nil {
		return LockTicketResponse{}, err
	}

	seedA, b32A, err := GenerateTOTPSeed()
	if err != nil {
		return LockTicketResponse{}, err
	}
	seedB, b32B, err := GenerateTOTPSeed()
	if err != nil {
		return LockTicketResponse{}, err
	}
	lockHex, err := GenerateHexID(4)
	if err != nil {
		return LockTicketResponse{}, err
	}
	joinToken, err := GenerateHexID(8)
	if err != nil {
		return LockTicketResponse{}, err
	}

	lockID := "lock_" + lockHex
	payloadYAML, err := yaml.Marshal(map[string]any{
		"event":      "lock_created",
		"lock_id":    lockID,
		"slots":      []int{slotA, slotB},
		"host_actor": actor,
	})
	if err != nil {
		return LockTicketResponse{}, err
	}

	meta, err := e.store.Append(string(payloadYAML), nil)
	if err != nil {
		return LockTicketResponse{}, err
	}

	e.slots[slotA] = &SlotSecret{
		LockID:  lockID,
		Role:    "A",
		Slot:    slotA,
		Seed:    seedA,
		SeedB32: b32A,
		Claimed: true,
	}
	secB := &SlotSecret{
		LockID:  lockID,
		Role:    "B",
		Slot:    slotB,
		Seed:    seedB,
		SeedB32: b32B,
		Claimed: false,
	}
	e.slots[slotB] = secB
	e.claimTokens[joinToken] = secB

	nextState, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return LockTicketResponse{}, err
	}
	e.syncDisplaysLocked(nextState)
	e.broadcastSSELocked(nextState)

	startStep := e.nowFn().UTC().Unix() / TOTPStepSeconds
	blkIdx, _ := toInt(meta["block_index"])
	return LockTicketResponse{
		LockID:         lockID,
		Role:           "A",
		Actor:          actor,
		TOTPSeedB32:    b32A,
		StartStep:      startStep,
		StepSeconds:    TOTPStepSeconds,
		PrefixSchedule: PrefixSchedule(e.cfg.EpochKey, slotA, startStep, 240),
		JoinToken:      joinToken,
		BlockIndex:     blkIdx,
		State:          nextState,
	}, nil
}

// ClaimLock redeems a one-time join token for Partner B and records slot_claimed on-chain.
func (e *Engine) ClaimLock(token string, actorRaw string) (LockTicketResponse, error) {
	actor := NormalizeActor(actorRaw)
	token = strings.TrimSpace(token)

	e.mu.Lock()
	defer e.mu.Unlock()

	state, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return LockTicketResponse{}, err
	}
	if !state.ChainValid {
		e.pushTamperDisplaysLocked()
		return LockTicketResponse{}, fmt.Errorf("chain verification failed: %s", state.TamperReason)
	}

	secB, ok := e.claimTokens[token]
	if !ok {
		return LockTicketResponse{}, errors.New("invalid or expired partner invite token")
	}
	if secB.Claimed {
		return LockTicketResponse{}, errors.New("partner invite token already claimed")
	}

	payloadYAML, err := yaml.Marshal(map[string]any{
		"event":   "slot_claimed",
		"lock_id": secB.LockID,
		"slot":    secB.Slot,
		"actor":   actor,
	})
	if err != nil {
		return LockTicketResponse{}, err
	}

	meta, err := e.store.Append(string(payloadYAML), nil)
	if err != nil {
		return LockTicketResponse{}, err
	}
	secB.Claimed = true
	delete(e.claimTokens, token)

	nextState, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return LockTicketResponse{}, err
	}
	e.syncDisplaysLocked(nextState)
	e.broadcastSSELocked(nextState)

	startStep := e.nowFn().UTC().Unix() / TOTPStepSeconds
	blkIdx, _ := toInt(meta["block_index"])
	return LockTicketResponse{
		LockID:         secB.LockID,
		Role:           "B",
		Actor:          actor,
		TOTPSeedB32:    secB.SeedB32,
		StartStep:      startStep,
		StepSeconds:    TOTPStepSeconds,
		PrefixSchedule: PrefixSchedule(e.cfg.EpochKey, secB.Slot, startStep, 240),
		BlockIndex:     blkIdx,
		State:          nextState,
	}, nil
}

// SubmitDial validates a signed 10-digit phone number (or HANGUP) from a booth keypad.
func (e *Engine) SubmitDial(terminalID string, rawInput string, ts int64, sig string) (DialDecision, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	state, usedSlotSteps, err := e.deriveVerifiedLocked()
	if err != nil {
		return DialDecision{}, err
	}
	if !state.ChainValid {
		e.pushTamperDisplaysLocked()
		e.broadcastSSELocked(state)
		return DialDecision{
			Accepted:    false,
			DisplayText: "tAnP",
			Reason:      state.TamperReason,
			State:       state,
		}, fmt.Errorf("chain tampered: %s", state.TamperReason)
	}

	secret, ok := e.cfg.TerminalSecrets[terminalID]
	if !ok {
		return DialDecision{
			Accepted:    false,
			DisplayText: "Err",
			Reason:      fmt.Sprintf("unknown terminal %q", terminalID),
			State:       state,
		}, fmt.Errorf("unknown terminal %q", terminalID)
	}
	if !VerifyTerminalInput(secret, terminalID, rawInput, ts, sig) {
		e.publishDisplayLocked(terminalID, DisplayCommand{
			Text:    "bad-S1g",
			LED:     "red",
			Blink:   true,
			Phase:   state.Phase,
			Message: "Invalid terminal HMAC signature",
		})
		return DialDecision{
			Accepted:    false,
			DisplayText: "bad-S1g",
			Reason:      "invalid terminal signature",
			State:       state,
		}, errors.New("invalid terminal signature")
	}

	if strings.EqualFold(strings.TrimSpace(rawInput), "HANGUP") {
		for _, call := range state.ActiveCalls {
			if call.Terminals[0] == terminalID || call.Terminals[1] == terminalID {
				nextState, err := e.endCallLocked(call.RoomID)
				if err != nil {
					return DialDecision{}, err
				}
				return DialDecision{
					Accepted:    true,
					DisplayText: "rEAdy",
					State:       nextState,
				}, nil
			}
		}
		return DialDecision{Accepted: true, DisplayText: "rEAdy", State: state}, nil
	}

	for _, call := range state.ActiveCalls {
		if call.Terminals[0] == terminalID || call.Terminals[1] == terminalID {
			e.publishDisplayLocked(terminalID, DisplayCommand{
				Text:         "BUSY",
				LED:          "amber",
				RoomID:       call.RoomID,
				PeerTerminal: otherTerm(call.Terminals, terminalID),
				LockID:       call.LockID,
				Phase:        state.Phase,
				Message:      "Booth in active call (press * to hang up)",
			})
			return DialDecision{
				Accepted:    false,
				DisplayText: "BUSY",
				Reason:      "terminal_busy",
				State:       state,
			}, nil
		}
	}

	digits := SanitizeDigits(rawInput)
	if len(digits) != 10 {
		e.publishDisplayLocked(terminalID, DisplayCommand{
			Text:    "10-d1g",
			LED:     "red",
			Blink:   true,
			Phase:   state.Phase,
			Message: "Enter 10-digit number + #",
		})
		return DialDecision{
			Accepted:    false,
			DisplayText: "10-d1g",
			Reason:      "expected 10 digits",
			State:       state,
		}, nil
	}

	prefixStr := digits[0:4]
	totpStr := digits[4:10]
	prefixInt, _ := strconv.Atoi(prefixStr)
	pretty, _ := FormatPhone10(prefixInt, totpStr)

	now := e.nowFn().UTC()
	nowStep := now.Unix() / TOTPStepSeconds

	var matched *SlotSecret
	var matchedStep int64
	replayed := false

	for _, step := range []int64{nowStep, nowStep - 1, nowStep + 1} {
		slot := UnmaskSlot(e.cfg.EpochKey, prefixInt, step)
		sec, exists := e.slots[slot]
		if !exists || !sec.Claimed {
			continue
		}
		if TOTPCode(sec.Seed, step) == totpStr {
			if usedSlotSteps[fmt.Sprintf("%d:%d", slot, step)] {
				replayed = true
				continue
			}
			matched = sec
			matchedStep = step
			break
		}
	}

	if matched == nil {
		if replayed {
			e.publishDisplayLocked(terminalID, DisplayCommand{
				Text:    "USED",
				LED:     "amber",
				Blink:   true,
				Phase:   state.Phase,
				Message: "Number already used; wait for next 30s rotation",
			})
			return DialDecision{
				Accepted:    false,
				DisplayText: "USED",
				Reason:      "replayed_totp_step",
				State:       state,
			}, nil
		}
		e.publishDisplayLocked(terminalID, DisplayCommand{
			Text:    "FAIL",
			LED:     "red",
			Blink:   true,
			Phase:   state.Phase,
			Message: "No matching lock for dialed number",
		})
		return DialDecision{
			Accepted:    false,
			DisplayText: "FAIL",
			Reason:      "invalid_number",
			State:       state,
		}, nil
	}

	customMeta := map[string]any{
		"terminal_id":  terminalID,
		"terminal_sig": sig,
	}

	// Check if partner already dialed this lock within the active window.
	var first *PendingDial
	for i := range state.PendingDials {
		if state.PendingDials[i].LockID == matched.LockID {
			first = &state.PendingDials[i]
			break
		}
	}

	if first == nil {
		dialPayload, _ := yaml.Marshal(map[string]any{
			"event":       "dial_in",
			"lock_id":     matched.LockID,
			"slot":        matched.Slot,
			"terminal_id": terminalID,
			"totp_step":   matchedStep,
			"result":      "valid",
		})
		if _, err := e.store.Append(string(dialPayload), customMeta); err != nil {
			return DialDecision{}, err
		}

		e.lastReveal = &RevealInfo{
			DialedPretty: pretty,
			Prefix4:      prefixStr,
			TOTP6:        totpStr,
			TOTPStep:     matchedStep,
			UnmaskedSlot: matched.Slot,
			LockID:       matched.LockID,
			TerminalID:   terminalID,
			Outcome:      "RINGING",
			Timestamp:    now,
		}

		nextState, _, err := e.deriveVerifiedLocked()
		if err != nil {
			return DialDecision{}, err
		}
		e.syncDisplaysLocked(nextState)
		e.broadcastSSELocked(nextState)

		return DialDecision{
			Accepted:    true,
			DisplayText: "rIng",
			State:       nextState,
		}, nil
	}

	if matched.Slot == first.Slot {
		e.publishDisplayLocked(terminalID, DisplayCommand{
			Text:    "dUP-U",
			LED:     "amber",
			Blink:   true,
			LockID:  matched.LockID,
			Phase:   state.Phase,
			Message: "Partner must dial their own 10-digit number",
		})
		return DialDecision{
			Accepted:    false,
			DisplayText: "dUP-U",
			Reason:      "duplicate_slot",
			State:       state,
		}, nil
	}

	if terminalID == first.TerminalID {
		e.publishDisplayLocked(terminalID, DisplayCommand{
			Text:    "dUP-t",
			LED:     "red",
			Blink:   true,
			LockID:  matched.LockID,
			Phase:   state.Phase,
			Message: "Two-person rule: partner must dial from another booth",
		})
		return DialDecision{
			Accepted:    false,
			DisplayText: "dUP-t",
			Reason:      "duplicate_terminal",
			State:       state,
		}, nil
	}

	roomHex, err := GenerateHexID(4)
	if err != nil {
		return DialDecision{}, err
	}
	roomID := "room_" + roomHex

	connPayload, _ := yaml.Marshal(map[string]any{
		"event":            "call_connected",
		"lock_id":          matched.LockID,
		"room_id":          roomID,
		"slots":            []int{first.Slot, matched.Slot},
		"terminals":        []string{first.TerminalID, terminalID},
		"dial_in_block":    first.BlockIndex,
		"second_totp_step": matchedStep,
	})
	if _, err := e.store.Append(string(connPayload), customMeta); err != nil {
		return DialDecision{}, err
	}

	e.lastReveal = &RevealInfo{
		DialedPretty: pretty,
		Prefix4:      prefixStr,
		TOTP6:        totpStr,
		TOTPStep:     matchedStep,
		UnmaskedSlot: matched.Slot,
		LockID:       matched.LockID,
		TerminalID:   terminalID,
		Outcome:      "CONNECTED",
		Timestamp:    now,
	}

	nextState, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return DialDecision{}, err
	}
	e.syncDisplaysLocked(nextState)
	e.broadcastSSELocked(nextState)

	return DialDecision{
		Accepted:    true,
		Connected:   true,
		DisplayText: "CnnCt",
		RoomID:      roomID,
		State:       nextState,
	}, nil
}

// EndCall records call_ended for roomID and restores both booths to ready/idle.
func (e *Engine) EndCall(roomID string) (SystemState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.endCallLocked(roomID)
}

func (e *Engine) endCallLocked(roomID string) (SystemState, error) {
	payloadYAML, _ := yaml.Marshal(map[string]any{
		"event":   "call_ended",
		"room_id": roomID,
	})
	if _, err := e.store.Append(string(payloadYAML), nil); err != nil {
		return SystemState{}, err
	}
	nextState, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return SystemState{}, err
	}
	e.syncDisplaysLocked(nextState)
	e.broadcastSSELocked(nextState)
	return nextState, nil
}

// TamperDemo deliberately alters a byte in the chain file on disk to demonstrate tamper detection.
func (e *Engine) TamperDemo() (SystemState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	raw, err := os.ReadFile(e.store.Path())
	if err != nil {
		return SystemState{}, err
	}
	content := string(raw)
	tampered := strings.Replace(content, "service: keyturn", "service: keyXXrn", 1)
	if tampered == content {
		tampered = content + "\n# tampered-byte\n"
	}
	if err := os.WriteFile(e.store.Path(), []byte(tampered), 0o644); err != nil {
		return SystemState{}, err
	}

	state, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return SystemState{}, err
	}
	e.pushTamperDisplaysLocked()
	e.broadcastSSELocked(state)
	return state, nil
}

// ResetChain re-initializes the chain file and clears in-memory lock secrets.
func (e *Engine) ResetChain() (SystemState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if _, err := e.store.Init("event: server_genesis\nservice: keyturn", "", nil); err != nil {
		return SystemState{}, err
	}
	e.slots = make(map[int]*SlotSecret)
	e.claimTokens = make(map[string]*SlotSecret)
	e.lastReveal = nil

	state, _, err := e.deriveVerifiedLocked()
	if err != nil {
		return SystemState{}, err
	}
	e.syncDisplaysLocked(state)
	e.broadcastSSELocked(state)
	return state, nil
}

func (e *Engine) allocFreeSlotLocked(exclude int) (int, error) {
	for range 200 {
		n, err := rand.Int(rand.Reader, big.NewInt(PrefixModulus))
		if err != nil {
			return 0, err
		}
		cand := int(n.Int64())
		if cand == exclude {
			continue
		}
		if _, used := e.slots[cand]; !used {
			return cand, nil
		}
	}
	return 0, errors.New("no free slots available")
}

func (e *Engine) deriveVerifiedLocked() (SystemState, map[string]bool, error) {
	report, err := e.store.Verify()
	if err != nil {
		return SystemState{}, nil, err
	}
	if !report.Valid {
		return SystemState{
			Phase:        PhaseTampered,
			ChainValid:   false,
			TamperReason: report.Reason,
			PendingDials: []PendingDial{},
			ActiveCalls:  []ActiveCall{},
			RecentCalls:  []ActiveCall{},
			LastReveal:   e.lastReveal,
		}, map[string]bool{}, nil
	}

	blocks, err := e.store.ReadTail(200)
	if err != nil {
		return SystemState{}, nil, err
	}
	state, used := DeriveState(blocks, e.cfg, e.nowFn().UTC())
	state.LastReveal = e.lastReveal
	return state, used, nil
}

func (e *Engine) syncDisplaysLocked(state SystemState) {
	if !state.ChainValid {
		e.pushTamperDisplaysLocked()
		return
	}

	now := e.nowFn().UTC()
	busy := make(map[string]ActiveCall)
	for _, call := range state.ActiveCalls {
		busy[call.Terminals[0]] = call
		busy[call.Terminals[1]] = call
	}
	ringing := make(map[string]PendingDial)
	for _, p := range state.PendingDials {
		ringing[p.TerminalID] = p
	}

	for termID := range e.cfg.TerminalSecrets {
		if call, ok := busy[termID]; ok {
			peer := otherTerm(call.Terminals, termID)
			e.publishDisplayLocked(termID, DisplayCommand{
				Text:         "CnnCt",
				LED:          "green",
				Blink:        true,
				RoomID:       call.RoomID,
				PeerTerminal: peer,
				LockID:       call.LockID,
				Phase:        state.Phase,
				Message:      fmt.Sprintf("Connected to %s (* to hang up)", peer),
			})
			continue
		}
		if p, ok := ringing[termID]; ok {
			cd := int(p.ExpiresAt.Sub(now).Seconds())
			if cd < 0 {
				cd = 0
			}
			e.publishDisplayLocked(termID, DisplayCommand{
				Text:         "rIng",
				LED:          "amber",
				Blink:        true,
				CountdownSec: cd,
				LockID:       p.LockID,
				Phase:        state.Phase,
				Message:      "Waiting for partner to dial at another booth",
			})
			continue
		}
		if state.ActiveLocks > 0 {
			e.publishDisplayLocked(termID, DisplayCommand{
				Text:    "rEAdy",
				LED:     "amber",
				Phase:   state.Phase,
				Message: "Dial your 10-digit number + #",
			})
		} else {
			e.publishDisplayLocked(termID, DisplayCommand{
				Text:    "UAIT",
				LED:     "amber",
				Phase:   PhaseIDLE,
				Message: "Scan lobby QR to create a shared lock",
			})
		}
	}
}

func (e *Engine) pushTamperDisplaysLocked() {
	for termID := range e.cfg.TerminalSecrets {
		e.publishDisplayLocked(termID, DisplayCommand{
			Text:    "tAnP",
			LED:     "red",
			Blink:   true,
			Phase:   PhaseTampered,
			Message: "Chain tamper detected! Switchboard halted.",
		})
	}
}

func (e *Engine) publishDisplayLocked(terminalID string, cmd DisplayCommand) {
	if e.onDisplay != nil {
		e.onDisplay(terminalID, cmd)
	}
}

func (e *Engine) broadcastSSELocked(state SystemState) {
	for ch := range e.sseSubs {
		select {
		case ch <- state:
		default:
		}
	}
}

func otherTerm(pair [2]string, self string) string {
	if pair[0] == self {
		return pair[1]
	}
	return pair[0]
}
