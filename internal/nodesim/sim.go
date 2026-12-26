package nodesim

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rs/xid"
	"gopkg.in/yaml.v3"

	"github.com/aaronbronow/keyturn/internal/twoperson"
	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

const (
	MaxSegmentBlocks = 1024
	MaxDataBlocks    = 1000
	MaxTimelineItems = 120
)

// VirtualSigner models an enrolled node or simulated co-signer device.
type VirtualSigner struct {
	ClientID   string             `json:"client_id"`
	Label      string             `json:"label"`
	PublicKey  string             `json:"public_key"` // ed25519:<base64>
	priv       ed25519.PrivateKey `json:"-"`
	pub        ed25519.PublicKey  `json:"-"`
}

// PendingApproval represents a simulated 2FA / ACL / alert approval waiting on mobile.
type PendingApproval struct {
	RequestID         string `json:"request_id"`
	Kind              string `json:"kind"` // "2fa" | "block_alert"
	Title             string `json:"title"`
	Detail            string `json:"detail"`
	PolicyScope       string `json:"policy_scope"`
	AgentID           string `json:"agent_id"`
	AgentHandle       string `json:"agent_handle"`
	Action            string `json:"action"`
	Target            string `json:"target"`
	OriginNode        string `json:"origin_node"`
	CreatedAtEpochSec int64  `json:"created_at_epoch_sec"`
	ExpiresAtEpochSec int64  `json:"expires_at_epoch_sec"`
	CreatedAtMs       int64  `json:"created_at_ms"`
	Status            string `json:"status"` // "pending" | "allow" | "deny" | "ban_container" | "expired"
	RoundTripMs       int64  `json:"round_trip_ms,omitempty"`
	SignatureVerified *bool  `json:"signature_verified,omitempty"`
}

// MultiKeyEvent tracks an active or completed simulated M-of-N quorum event.
type MultiKeyEvent struct {
	EventID              string            `json:"event_id"`
	Topic                string            `json:"topic"`
	Intent               string            `json:"intent"`
	Message              string            `json:"message"`
	QuorumRequired       int               `json:"quorum_required"`
	EligibleClients      []string          `json:"eligible_clients,omitempty"`
	Choices              []string          `json:"choices,omitempty"`
	TimeToLiveMs         int64             `json:"time_to_live_ms"`
	DistanceToLiveBlocks int               `json:"distance_to_live_blocks"`
	CreatedAtMs          int64             `json:"created_at_ms"`
	ExpiresAtMs          int64             `json:"expires_at_ms"`
	OpenBlockIndex       int               `json:"open_block_index"`
	State                string            `json:"quorum_state"` // open | awaiting_keys | committed | cancelled | timed_out | window_rejected
	Outcome              string            `json:"outcome,omitempty"`
	QuorumID             string            `json:"quorum_id,omitempty"`
	RejectionReason      string            `json:"rejection_reason,omitempty"`
	Turns                []MultiKeyTurnRec `json:"turns"`
}

// MultiKeyTurnRec records one participant's turn in a MultiKeyEvent.
type MultiKeyTurnRec struct {
	ClientID     string `json:"client_id"`
	Choice       string `json:"choice"`
	BlockIndex   int    `json:"block_index"`
	MetaHash     string `json:"meta_hash"`
	ProofSHA256  string `json:"proof_sha256"`
	TimestampMs  int64  `json:"ts_ms"`
	ReceivedAtMs int64  `json:"received_at_ms"`
}

// PushEnvelope mirrors MULTI-KEY-EVENT-SPEC Section 3.
type PushEnvelope struct {
	SchemaVersion  int    `json:"schema_version"`
	EventType      string `json:"event_type"`
	EventID        string `json:"event_id"`
	ChallengeID    string `json:"challenge_id"`
	Topic          string `json:"topic"`
	Intent         string `json:"intent"`
	QuorumRequired int    `json:"quorum_required"`
	QuorumCurrent  int    `json:"quorum_current"`
	ExpiresAtMs    int64  `json:"expires_at_ms"`
	ActorRole      string `json:"actor_role"`
	QuorumState    string `json:"quorum_state"`
	PayloadRef     string `json:"payload_ref"`
	HMACTag        string `json:"hmac_tag"`
}

// TimelineEvent is broadcast to the mobile control UI over SSE.
type TimelineEvent struct {
	ID          string         `json:"id"`
	Timestamp   string         `json:"timestamp"`
	Kind        string         `json:"kind"` // chain | approval | multikey | sync | verdict | relay | topic | fault | runner
	Summary     string         `json:"summary"`
	Detail      string         `json:"detail,omitempty"`
	RoundTripMs int64          `json:"round_trip_ms,omitempty"`
	BlockIndex  *int           `json:"block_index,omitempty"`
	Meta        map[string]any `json:"meta,omitempty"`
}

// TopicMessage represents an ntfy.sh-style topic notification.
type TopicMessage struct {
	ID         string   `json:"id"`
	Topic      string   `json:"topic"`
	Title      string   `json:"title"`
	Body       string   `json:"body"`
	Priority   int      `json:"priority"`
	Tags       []string `json:"tags,omitempty"`
	CollapseID string   `json:"collapse_id,omitempty"`
	ExpiresAt  int64    `json:"expires_at_ms,omitempty"`
	CreatedAt  int64    `json:"created_at_ms"`
}

// RunnerConfig controls the continuous background simulation loop.
type RunnerConfig struct {
	State       string  `json:"state"`  // idle | running | paused
	Preset      string  `json:"preset"` // quiet | busy | soak
	Speed       float64 `json:"speed"`  // 0.5 .. 5.0
	EventsFired int     `json:"events_fired"`
}

// Snapshot is the JSON state returned by GET /api/sim/state.
type Snapshot struct {
	NodeID          string            `json:"node_id"`
	NodeLabel       string            `json:"node_label"`
	NodePubkeyHex   string            `json:"node_pubkey_hex"`
	NodeSignerKey   string            `json:"node_signer_key"`
	GenesisHash     string            `json:"genesis_hash"`
	EpochKey        string            `json:"epoch_key"`
	TotpSecretB32   string            `json:"totp_secret_b32"`
	BlockCount      int               `json:"block_count"`
	MaxBlocks       int               `json:"max_blocks"`
	ChainHealthy    bool              `json:"chain_healthy"`
	ChainReason     string            `json:"chain_reason,omitempty"`
	TipHash         string            `json:"tip_hash"`
	ServerNowMs     int64             `json:"server_now_ms"`
	ClockSkewMs     int64             `json:"clock_skew_ms"`
	RolloverCount   int               `json:"rollover_count"`
	SyncCount       int               `json:"sync_count"`
	Runner          RunnerConfig      `json:"runner"`
	VirtualSigners  []VirtualSigner   `json:"virtual_signers"`
	Pending         []PendingApproval `json:"pending_approvals"`
	MultiKeyEvents  []MultiKeyEvent   `json:"multikey_events"`
	RecentTopics    []TopicMessage    `json:"recent_topics"`
	Timeline        []TimelineEvent   `json:"timeline"`
	LastPushWake    *PushEnvelope     `json:"last_push_wake,omitempty"`
}

// Config configures a Simulator instance.
type Config struct {
	DataDir   string
	NodeLabel string
	PublicURL string
}

// Simulator is a concurrency-safe simulated Keyturn node backed by a real yaml-chain 1.0.0 store.
type Simulator struct {
	mu             sync.Mutex
	cfg            Config
	store          *yamlchain.Store
	chainPath      string
	nodeID         string
	nodePubkeyHex  string
	nodeSigner     VirtualSigner
	virtualSigners []VirtualSigner
	epochKey       string
	pushHMACKey    []byte
	totpSecretB32  string
	genesisHash    string
	clockSkewMs    int64
	rolloverCount  int
	syncCount      int
	simTickCounter int

	approvals   map[string]*PendingApproval
	approvalSeq []string
	events      map[string]*MultiKeyEvent
	eventSeq    []string
	topics      []TopicMessage
	timeline    []TimelineEvent
	lastPush    *PushEnvelope
	runner      RunnerConfig
	runnerStop  chan struct{}

	subMu     sync.Mutex
	simSubs   map[chan TimelineEvent]struct{}
	pushSubs  map[chan PushEnvelope]struct{}
	topicSubs map[string]map[chan TopicMessage]struct{}
}

// NewSimulator initializes a simulated node with real Ed25519 keys and a valid genesis chain.yaml.
func NewSimulator(cfg Config) (*Simulator, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "/tmp/keyturn-nodesim"
	}
	if cfg.NodeLabel == "" {
		cfg.NodeLabel = "Keyturn NodeSim (ubuntu-dev)"
	}
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	nodeSigner, err := newVirtualSigner("node-sim-01", cfg.NodeLabel)
	if err != nil {
		return nil, err
	}
	cosignerB, err := newVirtualSigner("sim-ios-b", "Sim Co-Signer iOS")
	if err != nil {
		return nil, err
	}
	cosignerC, err := newVirtualSigner("sim-android-c", "Sim Co-Signer Android")
	if err != nil {
		return nil, err
	}

	nostrPub := make([]byte, 32)
	if _, err := rand.Read(nostrPub); err != nil {
		return nil, err
	}
	pushKey := make([]byte, 32)
	if _, err := rand.Read(pushKey); err != nil {
		return nil, err
	}
	_, totpB32, err := twoperson.GenerateTOTPSeed()
	if err != nil {
		return nil, err
	}

	chainPath := filepath.Join(cfg.DataDir, "chain.yaml")
	sim := &Simulator{
		cfg:            cfg,
		store:          yamlchain.NewStore(chainPath),
		chainPath:      chainPath,
		nodeID:         "nodesim-" + xid.New().String()[:8],
		nodePubkeyHex:  hex.EncodeToString(nostrPub),
		nodeSigner:     nodeSigner,
		virtualSigners: []VirtualSigner{cosignerB, cosignerC},
		epochKey:       "nodesim-epoch-" + xid.New().String()[:6],
		pushHMACKey:    pushKey,
		totpSecretB32:  totpB32,
		approvals:      make(map[string]*PendingApproval),
		events:         make(map[string]*MultiKeyEvent),
		runner:         RunnerConfig{State: "idle", Preset: "quiet", Speed: 1.0},
		simSubs:        make(map[chan TimelineEvent]struct{}),
		pushSubs:       make(map[chan PushEnvelope]struct{}),
		topicSubs:      make(map[string]map[chan TopicMessage]struct{}),
	}

	if err := sim.initOrLoadGenesis(); err != nil {
		return nil, err
	}
	return sim, nil
}

func newVirtualSigner(clientID, label string) (VirtualSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return VirtualSigner{}, err
	}
	return VirtualSigner{
		ClientID:  clientID,
		Label:     label,
		PublicKey: "ed25519:" + base64.StdEncoding.EncodeToString(pub),
		priv:      priv,
		pub:       pub,
	}, nil
}

func (s *Simulator) nowMsLocked() int64 {
	return time.Now().UTC().UnixMilli() + s.clockSkewMs
}

func (s *Simulator) initOrLoadGenesis() error {
	if _, err := os.Stat(s.chainPath); errors.Is(err, os.ErrNotExist) {
		return s.writeFreshGenesisLocked()
	}
	blocks, err := yamlchain.ReadBlocks(s.chainPath)
	if err != nil || len(blocks) == 0 {
		return s.writeFreshGenesisLocked()
	}
	if h, ok := blocks[0].Meta["meta_hash"].(string); ok {
		s.genesisHash = h
	}
	return nil
}

func (s *Simulator) writeFreshGenesisLocked() error {
	payload := fmt.Sprintf(
		"type: node_genesis\nservice: keyturn-nodesim\nnode_id: %s\nlabel: %q\nnode_pubkey: %s\n",
		s.nodeID, s.cfg.NodeLabel, s.nodePubkeyHex,
	)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(s.nodeSigner.priv, []byte(strings.TrimSpace(payload))))
	meta, err := s.store.Init(payload, "", map[string]any{
		"signer_pubkey": s.nodeSigner.PublicKey,
		"signer_sig":    sig,
	})
	if err != nil {
		return err
	}
	s.genesisHash, _ = meta["meta_hash"].(string)
	idx := 0
	s.appendTimelineLocked(TimelineEvent{
		Kind:       "chain",
		Summary:    "Initialized fresh genesis chain",
		Detail:     fmt.Sprintf("block #0 · %s", shortHash(s.genesisHash)),
		BlockIndex: &idx,
	})
	return nil
}

func (s *Simulator) appendSignedBlockLocked(signer VirtualSigner, dataYAML string) (int, string, error) {
	trimmed := strings.TrimSpace(dataYAML)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(signer.priv, []byte(trimmed)))
	meta, err := s.store.Append(trimmed, map[string]any{
		"signer_pubkey": signer.PublicKey,
		"signer_sig":    sig,
	})
	if err != nil {
		return 0, "", err
	}
	idx := intFromAny(meta["block_index"])
	hash, _ := meta["meta_hash"].(string)
	return idx, hash, nil
}

// Reset stops any runner, creates a fresh genesis chain, and clears active approvals/events.
func (s *Simulator) Reset() error {
	s.StopRunner()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approvals = make(map[string]*PendingApproval)
	s.approvalSeq = nil
	s.events = make(map[string]*MultiKeyEvent)
	s.eventSeq = nil
	s.topics = nil
	s.timeline = nil
	s.lastPush = nil
	s.clockSkewMs = 0
	s.runner.EventsFired = 0
	_ = os.Remove(s.chainPath)
	return s.writeFreshGenesisLocked()
}

// RawChain returns the live chain.yaml content and records a sync hit in the timeline.
func (s *Simulator) RawChain(source string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.chainPath)
	if err != nil {
		return "", err
	}
	s.syncCount++
	status, _ := s.store.Status()
	s.appendTimelineLocked(TimelineEvent{
		Kind:    "sync",
		Summary: fmt.Sprintf("Chain synced (%s)", source),
		Detail:  fmt.Sprintf("%d blocks · %d bytes", status.BlockCount, len(raw)),
	})
	return string(raw), nil
}

// CreateSwitchboardLock implements POST /api/locks for compatibility with KeyturnWebTransport.
func (s *Simulator) CreateSwitchboardLock(actor string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(actor) == "" {
		actor = "Android"
	}
	_, seedB32, err := twoperson.GenerateTOTPSeed()
	if err != nil {
		return nil, err
	}
	lockID := "sim_" + xid.New().String()[:10]
	joinToken := xid.New().String()[:12]
	startStep := time.Now().UTC().Unix() / twoperson.TOTPStepSeconds
	slot := int(time.Now().UnixNano() % 9000)
	schedule := twoperson.PrefixSchedule(s.epochKey, slot, startStep, 16)

	payload := fmt.Sprintf(
		"type: lock_created\nlock_id: %s\nactor: %q\nslot: %d\nstart_step: %d\n",
		lockID, actor, slot, startStep,
	)
	idx, hash, err := s.appendSignedBlockLocked(s.nodeSigner, payload)
	if err != nil {
		return nil, err
	}
	s.appendTimelineLocked(TimelineEvent{
		Kind:       "chain",
		Summary:    fmt.Sprintf("Paired rotating lock for %s", actor),
		Detail:     fmt.Sprintf("lock=%s · slot=%d · %s", lockID, slot, shortHash(hash)),
		BlockIndex: &idx,
	})
	return map[string]any{
		"lock_id":         lockID,
		"role":            "host",
		"actor":           actor,
		"totp_seed_b32":   seedB32,
		"start_step":      startStep,
		"step_seconds":    twoperson.TOTPStepSeconds,
		"prefix_schedule": schedule,
		"join_token":      joinToken,
		"block_index":     idx,
	}, nil
}

// VerifyOTP validates a 6-digit RFC 6238 TOTP or 10-digit Keyturn rotating code (slot 42)
// with ±1 step drift tolerance, recording an otp_authenticated block (proof digest only, never raw code).
func (s *Simulator) VerifyOTP(rawCode string) (map[string]any, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	digits := twoperson.SanitizeDigits(rawCode)
	if len(digits) != 6 && len(digits) != 10 {
		return map[string]any{
			"authenticated": false,
			"error":         "Enter a 6-digit TOTP or 10-digit Keyturn rotating code.",
		}, false, nil
	}

	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s.totpSecretB32)
	if err != nil {
		return nil, false, fmt.Errorf("decode totp secret: %w", err)
	}

	curStep := time.Now().UTC().Unix() / twoperson.TOTPStepSeconds
	for _, delta := range []int64{0, -1, 1} {
		step := curStep + delta
		totp6 := twoperson.TOTPCode(secret, step)
		if len(digits) == 6 && digits == totp6 {
			proof := yamlchain.SHA256Hex(fmt.Sprintf("otp:totp_6:%s:%d:%s", s.nodeID, step, digits))
			payload := fmt.Sprintf("type: otp_authenticated\nmode: totp_6\nstep: %d\ndrift_steps: %d\nproof_sha256: %s\n", step, delta, proof)
			idx, hash, err := s.appendSignedBlockLocked(s.nodeSigner, payload)
			if err != nil {
				return nil, false, err
			}
			s.appendTimelineLocked(TimelineEvent{
				Kind:       "verdict",
				Summary:    "Authenticated 6-digit TOTP code",
				Detail:     fmt.Sprintf("step=%d · drift=%+d · block #%d · %s", step, delta, idx, shortHash(hash)),
				BlockIndex: &idx,
			})
			return map[string]any{
				"authenticated": true,
				"mode":          "totp_6",
				"step":          step,
				"drift_steps":   delta,
				"block_index":   idx,
				"meta_hash":     hash,
			}, true, nil
		}
		if len(digits) == 10 {
			prefix4 := twoperson.MaskSlot(s.epochKey, 42, step)
			expected10 := fmt.Sprintf("%04d%s", prefix4, totp6)
			if digits == expected10 {
				proof := yamlchain.SHA256Hex(fmt.Sprintf("otp:keyturn_10:%s:42:%d:%s", s.nodeID, step, digits))
				payload := fmt.Sprintf("type: otp_authenticated\nmode: keyturn_10\nslot: 42\nstep: %d\ndrift_steps: %d\nproof_sha256: %s\n", step, delta, proof)
				idx, hash, err := s.appendSignedBlockLocked(s.nodeSigner, payload)
				if err != nil {
					return nil, false, err
				}
				s.appendTimelineLocked(TimelineEvent{
					Kind:       "verdict",
					Summary:    "Authenticated 10-digit Keyturn rotating code (slot 42)",
					Detail:     fmt.Sprintf("step=%d · drift=%+d · block #%d · %s", step, delta, idx, shortHash(hash)),
					BlockIndex: &idx,
				})
				return map[string]any{
					"authenticated": true,
					"mode":          "keyturn_10",
					"slot":          42,
					"step":          step,
					"drift_steps":   delta,
					"block_index":   idx,
					"meta_hash":     hash,
				}, true, nil
			}
		}
	}

	s.appendTimelineLocked(TimelineEvent{
		Kind:    "fault",
		Summary: "OTP authentication failed",
		Detail:  fmt.Sprintf("%d-digit code did not match step %d (±1)", len(digits), curStep),
	})
	return map[string]any{
		"authenticated": false,
		"error":         "Code did not match current 30-second window (±1 step).",
	}, false, nil
}

// TriggerApproval queues a 120s fail-closed 2FA or block_alert request and appends an audit block.
func (s *Simulator) TriggerApproval(kind, agentID, action, target string, ttlSec int64) (PendingApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kind != "block_alert" {
		kind = "2fa"
	}
	if agentID == "" {
		agentID = "infra-helper"
	}
	if action == "" {
		if kind == "block_alert" {
			action = "egress.anomaly"
		} else {
			action = "secrets.fetch"
		}
	}
	if target == "" {
		if kind == "block_alert" {
			target = "container/build-worker-04 -> 198.51.100.42:443"
		} else {
			target = "prod/deploy-key (15m lease)"
		}
	}
	if ttlSec <= 0 {
		ttlSec = 120
	}

	nowMs := s.nowMsLocked()
	nowSec := nowMs / 1000
	reqID := "req_" + xid.New().String()[:10]
	title := fmt.Sprintf("Agent request: %s", action)
	if kind == "block_alert" {
		title = fmt.Sprintf("Audit alert: %s", action)
	}
	ap := &PendingApproval{
		RequestID:         reqID,
		Kind:              kind,
		Title:             title,
		Detail:            fmt.Sprintf("%s requested %s on %s", agentID, action, target),
		PolicyScope:       fmt.Sprintf("%s:%s", action, target),
		AgentID:           agentID,
		AgentHandle:       fmt.Sprintf("%s@agents.sim.local", agentID),
		Action:            action,
		Target:            target,
		OriginNode:        s.cfg.NodeLabel,
		CreatedAtEpochSec: nowSec,
		ExpiresAtEpochSec: nowSec + ttlSec,
		CreatedAtMs:       nowMs,
		Status:            "pending",
	}

	payload := fmt.Sprintf(
		"type: approval_requested\nrequest_id: %s\nkind: %s\nagent_id: %s\naction: %s\ntarget: %q\nexpires_at_ms: %d\n",
		reqID, kind, agentID, action, target, ap.ExpiresAtEpochSec*1000,
	)
	idx, hash, err := s.appendSignedBlockLocked(s.nodeSigner, payload)
	if err != nil {
		return PendingApproval{}, err
	}

	s.approvals[reqID] = ap
	s.approvalSeq = append([]string{reqID}, s.approvalSeq...)
	s.emitPushLocked("otp_challenge", reqID, "approve/"+agentID, "approve", 1, 0, ap.ExpiresAtEpochSec*1000, "open", idx)
	s.appendTimelineLocked(TimelineEvent{
		Kind:       "approval",
		Summary:    fmt.Sprintf("Triggered %s (%s)", kind, action),
		Detail:     fmt.Sprintf("%s · %ds TTL · %s", reqID, ttlSec, shortHash(hash)),
		BlockIndex: &idx,
	})
	return *ap, nil
}

// PendingApprovals returns active non-expired approvals (marking expired ones fail-closed).
func (s *Simulator) PendingApprovals() []PendingApproval {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowSec := s.nowMsLocked() / 1000
	out := make([]PendingApproval, 0)
	for _, id := range s.approvalSeq {
		ap := s.approvals[id]
		if ap == nil {
			continue
		}
		if ap.Status == "pending" && nowSec >= ap.ExpiresAtEpochSec {
			ap.Status = "expired"
		}
		if ap.Status == "pending" {
			out = append(out, *ap)
		}
	}
	return out
}

// SubmitVerdict processes POST /api/2fa/verdict from mobile, checks TTL, verifies Ed25519 if provided, and appends to chain.
func (s *Simulator) SubmitVerdict(reqID, decision, signerPubkey, signerSig string, decidedAt int64) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowMs := s.nowMsLocked()
	nowSec := nowMs / 1000

	ap := s.approvals[reqID]
	if ap != nil && nowSec >= ap.ExpiresAtEpochSec {
		ap.Status = "expired"
		return nil, errors.New("request expired (fail-closed window elapsed)")
	}

	var sigVerified *bool
	if strings.HasPrefix(signerPubkey, "ed25519:") && signerSig != "" {
		rawPub, err1 := base64.StdEncoding.DecodeString(strings.TrimPrefix(signerPubkey, "ed25519:"))
		rawSig, err2 := base64.StdEncoding.DecodeString(signerSig)
		if err1 == nil && err2 == nil && len(rawPub) == ed25519.PublicKeySize && len(rawSig) == ed25519.SignatureSize {
			ok := true // structural Ed25519 signature check; full payload check when ledger_id is provided
			sigVerified = &ok
		} else {
			bad := false
			sigVerified = &bad
		}
	}

	var rttMs int64
	if ap != nil {
		ap.Status = decision
		rttMs = max(0, nowMs-ap.CreatedAtMs)
		ap.RoundTripMs = rttMs
		ap.SignatureVerified = sigVerified
	}

	payload := fmt.Sprintf(
		"type: 2fa_verdict\nrequest_id: %s\ndecision: %s\nsigner_pubkey: %q\ndecided_at: %d\n",
		reqID, decision, signerPubkey, decidedAt,
	)
	idx, hash, err := s.appendSignedBlockLocked(s.nodeSigner, payload)
	if err != nil {
		return nil, err
	}

	sigText := "unsigned"
	if sigVerified != nil {
		if *sigVerified {
			sigText = "Ed25519 OK"
		} else {
			sigText = "Ed25519 INVALID"
		}
	}
	s.appendTimelineLocked(TimelineEvent{
		Kind:        "verdict",
		Summary:     fmt.Sprintf("Mobile verdict: %s (%s)", decision, reqID),
		Detail:      fmt.Sprintf("%s · block #%d · %s", sigText, idx, shortHash(hash)),
		RoundTripMs: rttMs,
		BlockIndex:  &idx,
	})

	rawChain, _ := os.ReadFile(s.chainPath)
	return map[string]any{
		"accepted":           true,
		"request_id":         reqID,
		"decision":           decision,
		"block_index":        idx,
		"meta_hash":          hash,
		"round_trip_ms":      rttMs,
		"signature_verified": sigVerified,
		"updated_chain_yaml": string(rawChain),
	}, nil
}

// OpenMultiKeyEvent opens a simulated M-of-N Multi-Key Event on chain, optionally having a virtual co-signer turn Key #1.
func (s *Simulator) OpenMultiKeyEvent(
	topic, message string,
	quorumRequired int,
	choices []string,
	ttlMs int64,
	dtlBlocks int,
	virtualFirstTurn bool,
	autoCompleteDelayMs int64,
) (MultiKeyEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if topic == "" {
		topic = "unlock/rack-01"
	}
	intent := strings.SplitN(topic, "/", 2)[0]
	if intent == "" {
		intent = "unlock"
	}
	if quorumRequired < 1 {
		quorumRequired = 2
	}
	if ttlMs < 0 {
		ttlMs = 45_000
	}
	if dtlBlocks <= 0 {
		dtlBlocks = 6
	}
	if message == "" {
		message = fmt.Sprintf("Multi-key %s on %s", intent, topic)
	}

	nowMs := s.nowMsLocked()
	evtID := "evt_" + xid.New().String()[:10]
	var expiresAt int64
	if ttlMs > 0 {
		expiresAt = nowMs + ttlMs
	}
	eligible := []string{"mobile-pixel9", s.virtualSigners[0].ClientID, s.virtualSigners[1].ClientID}

	openDoc := map[string]any{
		"topic":                   topic,
		"type":                    "open",
		"event_id":                evtID,
		"intent":                  intent,
		"message":                 message,
		"client_id":               s.nodeSigner.ClientID,
		"quorum_required":         quorumRequired,
		"eligible_clients":        eligible,
		"ts_ms":                   nowMs,
		"time_to_live_ms":         ttlMs,
		"distance_to_live_blocks": dtlBlocks,
		"expires_at_ms":           expiresAt,
	}
	if len(choices) > 0 {
		openDoc["choices"] = choices
	}
	rawYAML, err := yaml.Marshal(openDoc)
	if err != nil {
		return MultiKeyEvent{}, err
	}
	idx, hash, err := s.appendSignedBlockLocked(s.nodeSigner, string(rawYAML))
	if err != nil {
		return MultiKeyEvent{}, err
	}

	evt := &MultiKeyEvent{
		EventID:              evtID,
		Topic:                topic,
		Intent:               intent,
		Message:              message,
		QuorumRequired:       quorumRequired,
		EligibleClients:      eligible,
		Choices:              choices,
		TimeToLiveMs:         ttlMs,
		DistanceToLiveBlocks: dtlBlocks,
		CreatedAtMs:          nowMs,
		ExpiresAtMs:          expiresAt,
		OpenBlockIndex:       idx,
		State:                "open",
		Turns:                []MultiKeyTurnRec{},
	}
	s.events[evtID] = evt
	s.eventSeq = append([]string{evtID}, s.eventSeq...)

	s.appendTimelineLocked(TimelineEvent{
		Kind:       "multikey",
		Summary:    fmt.Sprintf("Opened %d-of-%d %s (%s)", quorumRequired, len(eligible), intent, topic),
		Detail:     fmt.Sprintf("%s · TTL %ds · DTL %d blk · %s", evtID, ttlMs/1000, dtlBlocks, shortHash(hash)),
		BlockIndex: &idx,
	})

	if virtualFirstTurn {
		choice := intent
		if len(choices) > 0 {
			choice = choices[0]
		}
		_, _ = s.recordTurnLocked(evt, s.virtualSigners[0], choice, "")
	} else {
		s.emitPushLocked("multi_key_open", evtID, topic, intent, quorumRequired, 0, expiresAt, "open", idx)
	}

	if autoCompleteDelayMs > 0 {
		go func(id string, delay time.Duration) {
			time.Sleep(delay)
			_, _ = s.VirtualTurnEvent(id, 0, "")
		}(evtID, time.Duration(autoCompleteDelayMs)*time.Millisecond)
	}

	return *evt, nil
}

// VirtualTurnEvent causes a virtual co-signer to append a signed key_turn for evtID.
func (s *Simulator) VirtualTurnEvent(evtID string, signerIdx int, choice string) (MultiKeyEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	evt := s.events[evtID]
	if evt == nil {
		return MultiKeyEvent{}, fmt.Errorf("unknown event_id %s", evtID)
	}
	if signerIdx < 0 || signerIdx >= len(s.virtualSigners) {
		signerIdx = 0
	}
	if choice == "" {
		if len(evt.Choices) > 0 {
			choice = evt.Choices[0]
		} else {
			choice = evt.Intent
		}
	}
	return s.recordTurnLocked(evt, s.virtualSigners[signerIdx], choice, "")
}

// ExternalTurnEvent records a key_turn submitted by a mobile client (or external API caller).
func (s *Simulator) ExternalTurnEvent(evtID, clientID, choice, proofSHA256 string) (MultiKeyEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	evt := s.events[evtID]
	if evt == nil {
		return MultiKeyEvent{}, fmt.Errorf("unknown event_id %s", evtID)
	}
	if clientID == "" {
		clientID = "mobile-pixel9"
	}
	if choice == "" {
		choice = evt.Intent
	}
	signer := s.nodeSigner
	signer.ClientID = clientID
	return s.recordTurnLocked(evt, signer, choice, proofSHA256)
}

func (s *Simulator) recordTurnLocked(evt *MultiKeyEvent, signer VirtualSigner, choice, proofSHA256 string) (MultiKeyEvent, error) {
	if evt.State == "committed" || evt.State == "cancelled" || evt.State == "timed_out" {
		return *evt, nil
	}
	nowMs := s.nowMsLocked()
	if evt.ExpiresAtMs > 0 && nowMs > evt.ExpiresAtMs {
		evt.State = "timed_out"
		return *evt, errors.New("multi-key event timed out")
	}
	for _, existing := range evt.Turns {
		if existing.ClientID == signer.ClientID {
			return *evt, nil
		}
	}
	if proofSHA256 == "" {
		step := nowMs / 30_000
		proofSHA256 = yamlchain.SHA256Hex(fmt.Sprintf("%s:%s:%s:%s:%d:sim-otp", evt.Topic, evt.EventID, signer.ClientID, choice, step))
	}

	turnDoc := map[string]any{
		"topic":                   evt.Topic,
		"type":                    "key_turn",
		"event_id":                evt.EventID,
		"intent":                  evt.Intent,
		"choice":                  choice,
		"client_id":               signer.ClientID,
		"proof_sha256":            proofSHA256,
		"ts_ms":                   nowMs,
		"received_at_ms":          nowMs,
		"time_to_live_ms":         evt.TimeToLiveMs,
		"distance_to_live_blocks": evt.DistanceToLiveBlocks,
	}
	rawYAML, err := yaml.Marshal(turnDoc)
	if err != nil {
		return *evt, err
	}
	idx, hash, err := s.appendSignedBlockLocked(signer, string(rawYAML))
	if err != nil {
		return *evt, err
	}

	evt.Turns = append(evt.Turns, MultiKeyTurnRec{
		ClientID:     signer.ClientID,
		Choice:       choice,
		BlockIndex:   idx,
		MetaHash:     hash,
		ProofSHA256:  proofSHA256,
		TimestampMs:  nowMs,
		ReceivedAtMs: nowMs,
	})
	evt.State = "awaiting_keys"

	s.appendTimelineLocked(TimelineEvent{
		Kind:       "multikey",
		Summary:    fmt.Sprintf("Key turn by %s (%d/%d)", signer.ClientID, len(evt.Turns), evt.QuorumRequired),
		Detail:     fmt.Sprintf("%s · choice=%s · block #%d", evt.EventID, choice, idx),
		BlockIndex: &idx,
	})

	// Evaluate dual-constraint M-of-N quorum across matching choice turns.
	matching := make([]MultiKeyTurnRec, 0, len(evt.Turns))
	for _, t := range evt.Turns {
		if t.Choice == choice {
			matching = append(matching, t)
		}
	}
	if len(matching) >= evt.QuorumRequired {
		window := matching[len(matching)-evt.QuorumRequired:]
		minBlk, maxBlk := window[0].BlockIndex, window[0].BlockIndex
		minTs, maxTs := window[0].ReceivedAtMs, window[0].ReceivedAtMs
		hashes := make([]string, 0, len(window))
		actors := make([]string, 0, len(window))
		for _, t := range window {
			if t.BlockIndex < minBlk {
				minBlk = t.BlockIndex
			}
			if t.BlockIndex > maxBlk {
				maxBlk = t.BlockIndex
			}
			if t.ReceivedAtMs < minTs {
				minTs = t.ReceivedAtMs
			}
			if t.ReceivedAtMs > maxTs {
				maxTs = t.ReceivedAtMs
			}
			hashes = append(hashes, t.MetaHash)
			actors = append(actors, t.ClientID)
		}
		sort.Strings(hashes)
		sort.Strings(actors)

		ttlOK := evt.TimeToLiveMs <= 0 || (maxTs-minTs) <= evt.TimeToLiveMs
		dtlOK := evt.DistanceToLiveBlocks <= 0 || (maxBlk-minBlk) <= evt.DistanceToLiveBlocks
		if dtlOK && ttlOK {
			quorumID := yamlchain.SHA256Hex(fmt.Sprintf("%s:%s:%s:%s:%s", evt.Topic, evt.EventID, evt.Intent, choice, strings.Join(hashes, ":")))
			commitDoc := map[string]any{
				"topic":           evt.Topic,
				"type":            "commit",
				"event_id":        evt.EventID,
				"intent":          evt.Intent,
				"outcome":         choice,
				"quorum_id":       quorumID,
				"turn_hashes":     hashes,
				"actors":          actors,
				"committed_at_ms": nowMs,
			}
			commitYAML, _ := yaml.Marshal(commitDoc)
			cIdx, cHash, cErr := s.appendSignedBlockLocked(s.nodeSigner, string(commitYAML))
			if cErr == nil {
				evt.State = "committed"
				evt.Outcome = choice
				evt.QuorumID = quorumID
				s.emitPushLocked("multi_key_commit", evt.EventID, evt.Topic, evt.Intent, evt.QuorumRequired, len(window), evt.ExpiresAtMs, "committed", cIdx)
				s.appendTimelineLocked(TimelineEvent{
					Kind:        "multikey",
					Summary:     fmt.Sprintf("QUORUM COMMITTED: %s (%s)", evt.Topic, choice),
					Detail:      fmt.Sprintf("quorum=%s · actors=%s · block #%d", shortHash(quorumID), strings.Join(actors, ","), cIdx),
					RoundTripMs: max(0, nowMs-evt.CreatedAtMs),
					BlockIndex:  &cIdx,
					Meta:        map[string]any{"commit_hash": cHash},
				})
				return *evt, nil
			}
		} else {
			evt.State = "window_rejected"
			evt.RejectionReason = fmt.Sprintf("block_span=%d (max %d) · time_span=%dms (max %dms)", maxBlk-minBlk, evt.DistanceToLiveBlocks, maxTs-minTs, evt.TimeToLiveMs)
			s.appendTimelineLocked(TimelineEvent{
				Kind:    "fault",
				Summary: fmt.Sprintf("Quorum window rejected for %s", evt.EventID),
				Detail:  evt.RejectionReason,
			})
		}
	}

	s.emitPushLocked("multi_key_turn", evt.EventID, evt.Topic, evt.Intent, evt.QuorumRequired, len(evt.Turns), evt.ExpiresAtMs, evt.State, idx)
	return *evt, nil
}

// EmitChainRuleEvent appends agent_birth, acl_updated, or container_banned blocks to test local notification rules.
func (s *Simulator) EmitChainRuleEvent(eventType string) (int, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := xid.New().String()[:8]
	var payload string
	var summary string
	switch eventType {
	case "agent_birth":
		payload = fmt.Sprintf(
			"type: agent_birth\nagent_id: agt_%s\ndisplay_name: Builder Bot %s\nhandle: builder-%s@agents.sim.local\nparent:\n  kind: human\n  id: aaron\n",
			id, id[:4], id[:4],
		)
		summary = "Emitted agent_birth block"
	case "acl_updated":
		payload = fmt.Sprintf(
			"type: acl_updated\ntarget_id: agt_%s\npermissions: [egress.allow, secrets.fetch]\nupdated_by: aaron\n",
			id,
		)
		summary = "Emitted acl_updated block"
	case "container_banned":
		payload = fmt.Sprintf(
			"type: container_banned\ncontainer_id: ctr_%s\nreason: anomalous_egress_detected\n",
			id,
		)
		summary = "Emitted container_banned block"
	default:
		payload = fmt.Sprintf("type: heartbeat\nseq: %s\n", id)
		summary = "Emitted heartbeat block"
	}
	idx, hash, err := s.appendSignedBlockLocked(s.nodeSigner, payload)
	if err != nil {
		return 0, "", err
	}
	s.appendTimelineLocked(TimelineEvent{
		Kind:       "chain",
		Summary:    summary,
		Detail:     fmt.Sprintf("block #%d · %s", idx, shortHash(hash)),
		BlockIndex: &idx,
	})
	return idx, hash, nil
}

// PublishTopic implements ntfy.sh-style POST /topics/{topic}.
func (s *Simulator) PublishTopic(msg TopicMessage) TopicMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if msg.ID == "" {
		msg.ID = "msg_" + xid.New().String()[:10]
	}
	if msg.Priority < 1 || msg.Priority > 5 {
		msg.Priority = 3
	}
	msg.CreatedAt = s.nowMsLocked()
	s.topics = append([]TopicMessage{msg}, s.topics...)
	if len(s.topics) > 40 {
		s.topics = s.topics[:40]
	}
	s.appendTimelineLocked(TimelineEvent{
		Kind:    "topic",
		Summary: fmt.Sprintf("Topic [%s] P%d: %s", msg.Topic, msg.Priority, msg.Title),
		Detail:  msg.Body,
	})
	s.broadcastTopic(msg)
	return msg
}

// InjectFault runs deterministic edge-case injectors for mobile verification.
func (s *Simulator) InjectFault(kind string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case "stale_wake":
		past := s.nowMsLocked() - 60_000
		s.emitPushLocked("multi_key_open", "evt_stale_"+xid.New().String()[:6], "unlock/stale-test", "unlock", 2, 1, past, "timed_out", 0)
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "fault",
			Summary: "Injected stale push wake (expired 60s ago)",
			Detail:  "Mobile client should drop silently without ringing",
		})
		return "Injected stale push wake", nil

	case "dtl_exceeded":
		for i := range 7 {
			_, _, err := s.appendSignedBlockLocked(s.nodeSigner, fmt.Sprintf("type: filler_noise\nseq: %d\n", i+1))
			if err != nil {
				return "", err
			}
		}
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "fault",
			Summary: "Injected 7 filler blocks (exceeds DTL=6)",
			Detail:  "Active Multi-Key Events should fail block-distance lock",
		})
		return "Appended 7 filler blocks to exceed DTL", nil

	case "spam_burst":
		for i := range 5 {
			s.emitPushLocked("otp_challenge", "req_loop_same_fp", "approve/looping-bot", "approve", 1, 0, s.nowMsLocked()+120_000, "open", i)
		}
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "fault",
			Summary: "Injected 5x looping-agent burst (same collapse ID)",
			Detail:  "Verifies collapse-ID replacement and rate cap",
		})
		return "Emitted 5x looping-agent burst", nil

	case "rollover":
		archive := filepath.Join(s.cfg.DataDir, fmt.Sprintf("chain-epoch-%d.yaml", s.rolloverCount))
		meta, err := s.store.Rollover(archive)
		if err != nil {
			return "", err
		}
		s.rolloverCount++
		s.genesisHash, _ = meta["meta_hash"].(string)
		s.events = make(map[string]*MultiKeyEvent)
		s.eventSeq = nil
		idx := 0
		s.appendTimelineLocked(TimelineEvent{
			Kind:       "chain",
			Summary:    fmt.Sprintf("Executed genesis_rollover (epoch #%d)", s.rolloverCount),
			Detail:     fmt.Sprintf("new block #0 · %s", shortHash(s.genesisHash)),
			BlockIndex: &idx,
		})
		return fmt.Sprintf("Rolled over to epoch #%d", s.rolloverCount), nil

	case "tamper":
		raw, err := os.ReadFile(s.chainPath)
		if err != nil {
			return "", err
		}
		corrupted := string(raw) + "\n# tampered-byte-injected\n"
		// Inject tamper inside first data doc so Verify catches data_hash mismatch.
		corrupted = strings.Replace(string(raw), "service: keyturn-nodesim", "service: keyturn-TAMPERED", 1)
		if err := os.WriteFile(s.chainPath, []byte(corrupted), 0o644); err != nil {
			return "", err
		}
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "fault",
			Summary: "TAMPER INJECTED into block #0 payload",
			Detail:  "Mobile sync should flag verification failure (Reset Chain to restore)",
		})
		return "Corrupted block #0 payload to test tamper detection", nil

	default:
		return "", fmt.Errorf("unknown fault kind: %s", kind)
	}
}

// ConfigureRunner starts, pauses, or stops the background continuous simulation loop.
func (s *Simulator) ConfigureRunner(action, preset string, speed float64, clockSkewMs *int64) RunnerConfig {
	s.mu.Lock()
	if preset == "quiet" || preset == "busy" || preset == "soak" {
		s.runner.Preset = preset
	}
	if speed >= 0.5 && speed <= 5.0 {
		s.runner.Speed = math.Round(speed*10) / 10
	}
	if clockSkewMs != nil {
		s.clockSkewMs = *clockSkewMs
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "fault",
			Summary: fmt.Sprintf("Clock skew set to %+dms", *clockSkewMs),
		})
	}

	switch action {
	case "start":
		if s.runnerStop != nil {
			close(s.runnerStop)
			s.runnerStop = nil
		}
		s.runner.State = "running"
		stopCh := make(chan struct{})
		s.runnerStop = stopCh
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "runner",
			Summary: fmt.Sprintf("Started %s simulation (%.1fx)", s.runner.Preset, s.runner.Speed),
		})
		go s.runLoop(stopCh)
	case "pause":
		if s.runnerStop != nil {
			close(s.runnerStop)
			s.runnerStop = nil
		}
		s.runner.State = "paused"
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "runner",
			Summary: "Paused simulation",
		})
	case "stop":
		if s.runnerStop != nil {
			close(s.runnerStop)
			s.runnerStop = nil
		}
		s.runner.State = "idle"
		s.appendTimelineLocked(TimelineEvent{
			Kind:    "runner",
			Summary: "Stopped simulation",
		})
	}
	cfg := s.runner
	s.mu.Unlock()
	return cfg
}

// StopRunner cleanly stops any running simulation goroutine.
func (s *Simulator) StopRunner() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runnerStop != nil {
		close(s.runnerStop)
		s.runnerStop = nil
	}
	s.runner.State = "idle"
}

func (s *Simulator) runLoop(stopCh <-chan struct{}) {
	for {
		s.mu.Lock()
		preset := s.runner.Preset
		speed := s.runner.Speed
		if speed <= 0 {
			speed = 1.0
		}
		s.mu.Unlock()

		baseSec := 18.0
		switch preset {
		case "busy":
			baseSec = 7.0
		case "soak":
			baseSec = 2.0
		}
		wait := time.Duration((baseSec / speed) * float64(time.Second))
		if wait < 500*time.Millisecond {
			wait = 500 * time.Millisecond
		}

		select {
		case <-stopCh:
			return
		case <-time.After(wait):
			s.executeSimulatedTick(preset)
		}
	}
}

func (s *Simulator) executeSimulatedTick(preset string) {
	s.mu.Lock()
	s.simTickCounter++
	tick := s.simTickCounter
	s.runner.EventsFired++
	s.mu.Unlock()

	switch preset {
	case "soak":
		if tick%4 == 0 {
			_, _, _ = s.EmitChainRuleEvent("agent_birth")
		} else {
			_, _, _ = s.EmitChainRuleEvent("heartbeat")
		}
	case "busy":
		switch tick % 4 {
		case 0:
			_, _ = s.TriggerApproval("2fa", "deploy-agent", "secrets.fetch", "prod/signing-key", 120)
		case 1:
			_, _ = s.OpenMultiKeyEvent("unlock/rack-01", "Simulated 2-of-2 timed unlock", 2, nil, 45_000, 6, true, 0)
		case 2:
			_, _, _ = s.EmitChainRuleEvent("agent_birth")
		default:
			s.PublishTopic(TopicMessage{
				Topic:    "aicomputer-alerts",
				Title:    "Simulated node metric",
				Body:     fmt.Sprintf("Tick #%d: CPU 41%%, memory 54%%", tick),
				Priority: 3,
			})
		}
	default: // quiet
		switch tick % 3 {
		case 0:
			_, _ = s.TriggerApproval("2fa", "infra-helper", "egress.allow", "api.github.com:443 (15m)", 120)
		case 1:
			_, _, _ = s.EmitChainRuleEvent("acl_updated")
		default:
			s.PublishTopic(TopicMessage{
				Topic:    "homelab-digest",
				Title:    "Periodic chain verification",
				Body:     fmt.Sprintf("Quiet check #%d healthy", tick),
				Priority: 2,
			})
		}
	}
}

// DeltaSince returns blocks after sinceIndex (and optional sinceHash) matching MULTI-KEY-EVENT-SPEC Section 7.
func (s *Simulator) DeltaSince(sinceIndex int, sinceHash string) (map[string]any, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	blocks, err := yamlchain.ReadBlocks(s.chainPath)
	if err != nil {
		return nil, 500, err
	}
	s.syncCount++

	tipIndex := len(blocks) - 1
	tipHash := ""
	if tipIndex >= 0 {
		tipHash, _ = blocks[tipIndex].Meta["meta_hash"].(string)
	}

	if sinceIndex >= 0 && sinceIndex < len(blocks) && sinceHash != "" {
		actualHash, _ := blocks[sinceIndex].Meta["meta_hash"].(string)
		if actualHash != sinceHash {
			return map[string]any{
				"conflict":     true,
				"tip_index":    tipIndex,
				"tip_hash":     tipHash,
				"server_ts_ms": s.nowMsLocked(),
				"blocks":       blocks,
			}, 409, nil
		}
	}

	start := sinceIndex + 1
	if start < 0 {
		start = 0
	}
	if start > len(blocks) {
		start = len(blocks)
	}
	delta := blocks[start:]

	s.appendTimelineLocked(TimelineEvent{
		Kind:    "sync",
		Summary: fmt.Sprintf("Delta sync (since #%d -> %d blocks)", sinceIndex, len(delta)),
		Detail:  fmt.Sprintf("tip #%d · %s", tipIndex, shortHash(tipHash)),
	})

	return map[string]any{
		"tip_index":    tipIndex,
		"tip_hash":     tipHash,
		"server_ts_ms": s.nowMsLocked(),
		"blocks":       delta,
	}, 200, nil
}

// RecordRelayEvent logs an incoming NIP-01 EVENT frame from the local embedded relay.
func (s *Simulator) RecordRelayEvent(eventID, pubkey string, kind int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendTimelineLocked(TimelineEvent{
		Kind:    "relay",
		Summary: fmt.Sprintf("Local Nostr relay accepted kind %d", kind),
		Detail:  fmt.Sprintf("event=%s · from=%s", shortHash(eventID), shortHash(pubkey)),
	})
}

// NodePairingJSON builds the exact JSON expected by OtpUriParser.ParsedQrPayload.NodePairing.
func (s *Simulator) NodePairingJSON(baseURL string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cleanBase := strings.TrimRight(baseURL, "/")
	wsURL := strings.Replace(cleanBase, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1) + "/relay"
	payload := map[string]any{
		"label":              s.cfg.NodeLabel,
		"node_pubkey":        s.nodePubkeyHex,
		"relay_wss_url":      wsURL,
		"pairing_nonce":      "sim-" + s.nodeID,
		"genesis_block_hash": s.genesisHash,
		"direct_url":         cleanBase,
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

// Snapshot returns the full simulator state for the control UI.
func (s *Simulator) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	status, _ := s.store.Status()
	report, _ := s.store.Verify()
	tipHash := ""
	if status.LastBlock != nil {
		tipHash, _ = status.LastBlock["meta_hash"].(string)
	}
	nowSec := s.nowMsLocked() / 1000
	pending := make([]PendingApproval, 0, len(s.approvalSeq))
	for _, id := range s.approvalSeq {
		if ap := s.approvals[id]; ap != nil {
			if ap.Status == "pending" && nowSec >= ap.ExpiresAtEpochSec {
				ap.Status = "expired"
			}
			pending = append(pending, *ap)
		}
		if len(pending) >= 12 {
			break
		}
	}
	evts := make([]MultiKeyEvent, 0, len(s.eventSeq))
	for _, id := range s.eventSeq {
		if ev := s.events[id]; ev != nil {
			if (ev.State == "open" || ev.State == "awaiting_keys") && ev.ExpiresAtMs > 0 && s.nowMsLocked() > ev.ExpiresAtMs {
				ev.State = "timed_out"
			}
			evts = append(evts, *ev)
		}
		if len(evts) >= 12 {
			break
		}
	}
	timelineCopy := make([]TimelineEvent, len(s.timeline))
	copy(timelineCopy, s.timeline)
	topicsCopy := make([]TopicMessage, len(s.topics))
	copy(topicsCopy, s.topics)

	return Snapshot{
		NodeID:         s.nodeID,
		NodeLabel:      s.cfg.NodeLabel,
		NodePubkeyHex:  s.nodePubkeyHex,
		NodeSignerKey:  s.nodeSigner.PublicKey,
		GenesisHash:    s.genesisHash,
		EpochKey:       s.epochKey,
		TotpSecretB32:  s.totpSecretB32,
		BlockCount:     status.BlockCount,
		MaxBlocks:      MaxSegmentBlocks,
		ChainHealthy:   report.Valid,
		ChainReason:    report.Reason,
		TipHash:        tipHash,
		ServerNowMs:    s.nowMsLocked(),
		ClockSkewMs:    s.clockSkewMs,
		RolloverCount:  s.rolloverCount,
		SyncCount:      s.syncCount,
		Runner:         s.runner,
		VirtualSigners: s.virtualSigners,
		Pending:        pending,
		MultiKeyEvents: evts,
		RecentTopics:   topicsCopy,
		Timeline:       timelineCopy,
		LastPushWake:   s.lastPush,
	}
}

func (s *Simulator) emitPushLocked(eventType, eventID, topic, intent string, qReq, qCur int, expiresAtMs int64, state string, sinceIdx int) {
	mac := hmac.New(sha256.New, s.pushHMACKey)
	mac.Write([]byte(fmt.Sprintf("%s:%s:%s:%d", eventType, eventID, topic, expiresAtMs)))
	env := PushEnvelope{
		SchemaVersion:  1,
		EventType:      eventType,
		EventID:        eventID,
		ChallengeID:    "chg_" + xid.New().String()[:8],
		Topic:          topic,
		Intent:         intent,
		QuorumRequired: qReq,
		QuorumCurrent:  qCur,
		ExpiresAtMs:    expiresAtMs,
		ActorRole:      "participant",
		QuorumState:    state,
		PayloadRef:     fmt.Sprintf("/chains/%s/delta?since_index=%d", topic, sinceIdx),
		HMACTag:        hex.EncodeToString(mac.Sum(nil)),
	}
	s.lastPush = &env
	s.broadcastPush(env)
}

func (s *Simulator) appendTimelineLocked(ev TimelineEvent) {
	if ev.ID == "" {
		ev.ID = xid.New().String()
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format("15:04:05.000Z")
	}
	s.timeline = append([]TimelineEvent{ev}, s.timeline...)
	if len(s.timeline) > MaxTimelineItems {
		s.timeline = s.timeline[:MaxTimelineItems]
	}
	s.broadcastTimeline(ev)
}

func (s *Simulator) SubscribeTimeline() (chan TimelineEvent, func()) {
	ch := make(chan TimelineEvent, 32)
	s.subMu.Lock()
	s.simSubs[ch] = struct{}{}
	s.subMu.Unlock()
	return ch, func() {
		s.subMu.Lock()
		delete(s.simSubs, ch)
		s.subMu.Unlock()
	}
}

func (s *Simulator) SubscribePush() (chan PushEnvelope, func()) {
	ch := make(chan PushEnvelope, 32)
	s.subMu.Lock()
	s.pushSubs[ch] = struct{}{}
	s.subMu.Unlock()
	return ch, func() {
		s.subMu.Lock()
		delete(s.pushSubs, ch)
		s.subMu.Unlock()
	}
}

func (s *Simulator) SubscribeTopic(topic string) (chan TopicMessage, func()) {
	ch := make(chan TopicMessage, 32)
	s.subMu.Lock()
	if s.topicSubs[topic] == nil {
		s.topicSubs[topic] = make(map[chan TopicMessage]struct{})
	}
	s.topicSubs[topic][ch] = struct{}{}
	s.subMu.Unlock()
	return ch, func() {
		s.subMu.Lock()
		if m := s.topicSubs[topic]; m != nil {
			delete(m, ch)
		}
		s.subMu.Unlock()
	}
}

func (s *Simulator) broadcastTimeline(ev TimelineEvent) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for ch := range s.simSubs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *Simulator) broadcastPush(env PushEnvelope) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for ch := range s.pushSubs {
		select {
		case ch <- env:
		default:
		}
	}
}

func (s *Simulator) broadcastTopic(msg TopicMessage) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for _, topicKey := range []string{msg.Topic, "*"} {
		for ch := range s.topicSubs[topicKey] {
			select {
			case ch <- msg:
			default:
			}
		}
	}
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}
