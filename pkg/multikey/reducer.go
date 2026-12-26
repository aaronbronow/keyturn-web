package multikey

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

const (
	MaxSegmentBlocks            = 1024
	MaxDataBlocks               = 1000
	ReservedControlBlocks       = 24
	DefaultClockSkewToleranceMs = int64(5000)
)

// BlockKind distinguishes normal data blocks from reserved control/management blocks.
type BlockKind string

const (
	BlockKindData    BlockKind = "data"
	BlockKindControl BlockKind = "control"
)

// SegmentBudget summarizes usage against the 1,000 data + 24 control cap.
type SegmentBudget struct {
	TotalBlocks            int  `json:"total_blocks"`
	DataBlocks             int  `json:"data_blocks"`
	ControlBlocks          int  `json:"control_blocks"`
	DataLimitReached       bool `json:"data_limit_reached"`
	SegmentFull            bool `json:"segment_full"`
	ShouldTriggerRollover  bool `json:"should_trigger_rollover"`
	RemainingDataSlots     int  `json:"remaining_data_slots"`
	RemainingControlSlots  int  `json:"remaining_control_slots"`
}

// TrailingWindow is the client-side bounded window fallback when an unmanaged chain exceeds 1,024 blocks.
type TrailingWindow struct {
	Blocks             []yamlchain.Block
	AnchorIndex        int
	AnchorPrevMetaHash string
	TrimmedCount       int
}

// OpenRecord represents a parsed "open" block.
type OpenRecord struct {
	Topic                string
	EventID              string
	Intent               string
	Message              string
	ClientID             string
	QuorumRequired       int
	EligibleClients      []string
	Choices              []string
	TimestampMs          int64
	TimeToLiveMs         int64
	DistanceToLiveBlocks int
	ExpiresAtMs          int64
	BlockIndex           int
	MetaHash             string
}

// TurnRecord represents a verified "key_turn" block.
type TurnRecord struct {
	Topic                string
	EventID              string
	Intent               string
	Choice               string
	ClientID             string
	ProofSHA256          string
	TimestampMs          int64
	ReceivedAtMs         int64
	EffectiveTsMs        int64
	TimeToLiveMs         int64
	DistanceToLiveBlocks int
	BlockIndex           int
	MetaHash             string
}

// CommitRecord represents an on-chain or derived convergent "commit".
type CommitRecord struct {
	Topic         string
	EventID       string
	Intent        string
	Outcome       string
	QuorumID      string
	TurnHashes    []string
	Actors        []string
	CommittedAtMs int64
	BlockIndex    int
	MetaHash      string
	OnChain       bool
}

// EventState is the deterministic reduced state for a single (topic, event_id).
type EventState struct {
	Topic                string
	EventID              string
	Intent               string
	Message              string
	QuorumRequired       int
	EligibleClients      []string
	Choices              []string
	TimeToLiveMs         int64
	DistanceToLiveBlocks int
	ExpiresAtMs          int64
	Status               string // open | awaiting_keys | committed | cancelled | timed_out
	ValidTurns           []TurnRecord
	RejectedTurns        []RejectedTurn
	Commit               *CommitRecord
	CancelReason         string
	CancelledBy          string
}

// RejectedTurn explains why a key_turn block was ignored by the reducer.
type RejectedTurn struct {
	BlockIndex int
	ClientID   string
	Reason     string
}

// ReduceOptions configures optional signature verification and evaluation clock.
type ReduceOptions struct {
	EnrolledPubkeys      map[string]ed25519.PublicKey
	ClockSkewToleranceMs int64
	NowMs                int64
}

// ReduceResult contains all reduced events keyed by "<topic>::<event_id>".
type ReduceResult struct {
	Events      map[string]*EventState
	EventsByID  map[string]*EventState
	BlockCount  int
	Budget      SegmentBudget
}

// ForkWinner reports the canonical winning branch for competing commits of the same quorum_id.
type ForkWinner struct {
	BranchIndex    int
	ChainLength    int
	CommitMetaHash string
	TipMetaHash    string
}

// ComputeProofSHA256 derives the zero-leakage OTP proof digest.
func ComputeProofSHA256(topic, eventID, clientID, choice string, otpStep int64, otpCode string) string {
	raw := fmt.Sprintf("%s:%s:%s:%s:%d:%s", topic, eventID, clientID, choice, otpStep, otpCode)
	return yamlchain.SHA256Hex(raw)
}

// ComputeQuorumID derives the canonical convergent quorum_id across M participating turn meta_hashes.
func ComputeQuorumID(topic, eventID, intent, outcome string, turnMetaHashes []string) string {
	sorted := append([]string(nil), turnMetaHashes...)
	sort.Strings(sorted)
	raw := fmt.Sprintf("%s:%s:%s:%s:%s", topic, eventID, intent, outcome, strings.Join(sorted, ":"))
	return yamlchain.SHA256Hex(raw)
}

// ClassifyBlockKind returns BlockKindControl for reserved chain/node management blocks and BlockKindData otherwise.
func ClassifyBlockKind(blockType string, hasGenesisRollover bool) BlockKind {
	if hasGenesisRollover {
		return BlockKindControl
	}
	switch blockType {
	case "genesis_rollover", "admin_pair", "acl_updated", "identity_revoked", "container_banned", "cert_rotation":
		return BlockKindControl
	default:
		return BlockKindData
	}
}

// CheckSegmentBudget evaluates block counts against the 1,000 data + 24 reserved control budget.
func CheckSegmentBudget(blocks []yamlchain.Block) SegmentBudget {
	var dataCount, ctrlCount int
	for _, blk := range blocks {
		m := parseYAMLMap(blk.DataRaw)
		typ := strField(m, "type")
		_, hasRollover := m["genesis_rollover"]
		if ClassifyBlockKind(typ, hasRollover) == BlockKindControl {
			ctrlCount++
		} else {
			dataCount++
		}
	}
	total := len(blocks)
	remData := max(0, MaxDataBlocks-dataCount)
	remCtrl := max(0, ReservedControlBlocks-ctrlCount)
	return SegmentBudget{
		TotalBlocks:           total,
		DataBlocks:            dataCount,
		ControlBlocks:         ctrlCount,
		DataLimitReached:      dataCount >= MaxDataBlocks,
		SegmentFull:           total >= MaxSegmentBlocks,
		ShouldTriggerRollover: dataCount >= MaxDataBlocks,
		RemainingDataSlots:    remData,
		RemainingControlSlots: remCtrl,
	}
}

// RetainTrailingWindow keeps at most maxBlocks trailing blocks (default 1,024) anchored to a verified checkpoint.
func RetainTrailingWindow(blocks []yamlchain.Block, maxBlocks int) TrailingWindow {
	if maxBlocks <= 0 {
		maxBlocks = MaxSegmentBlocks
	}
	if len(blocks) <= maxBlocks {
		anchorPrev := yamlchain.GenesisPrevHash
		anchorIdx := 0
		if len(blocks) > 0 {
			anchorIdx = blocks[0].Index
			if p, ok := blocks[0].Meta["prev_meta_hash"].(string); ok {
				anchorPrev = p
			}
		}
		return TrailingWindow{
			Blocks:             blocks,
			AnchorIndex:        anchorIdx,
			AnchorPrevMetaHash: anchorPrev,
			TrimmedCount:       0,
		}
	}
	start := len(blocks) - maxBlocks
	retained := blocks[start:]
	anchorPrev, _ := retained[0].Meta["prev_meta_hash"].(string)
	return TrailingWindow{
		Blocks:             retained,
		AnchorIndex:        retained[0].Index,
		AnchorPrevMetaHash: anchorPrev,
		TrimmedCount:       start,
	}
}

// ReduceYAML verifies raw yaml-chain 1.0.0 text and folds all Multi-Key Event blocks deterministically.
func ReduceYAML(chainYAML string, opts ReduceOptions) (ReduceResult, error) {
	report, err := yamlchain.VerifyReader(strings.NewReader(chainYAML))
	if err != nil {
		return ReduceResult{}, err
	}
	if !report.Valid {
		return ReduceResult{}, fmt.Errorf("chain verification failed at block %d (%s): %s", report.BlockIndex, report.TamperedComponent, report.Reason)
	}
	blocks, err := parseBlocksFromString(chainYAML)
	if err != nil {
		return ReduceResult{}, err
	}
	return ReduceBlocks(blocks, opts)
}

// ReduceBlocks folds an ordered slice of verified yamlchain.Blocks into deterministic Multi-Key Event states.
func ReduceBlocks(blocks []yamlchain.Block, opts ReduceOptions) (ReduceResult, error) {
	skewTol := opts.ClockSkewToleranceMs
	if skewTol <= 0 {
		skewTol = DefaultClockSkewToleranceMs
	}

	res := ReduceResult{
		Events:     make(map[string]*EventState),
		EventsByID: make(map[string]*EventState),
		BlockCount: len(blocks),
		Budget:     CheckSegmentBudget(blocks),
	}

	seenMetaHash := make(map[string]bool)
	seenReplay := make(map[string]bool) // client_id|proof_sha256|topic

	for _, blk := range blocks {
		metaHash, _ := blk.Meta["meta_hash"].(string)
		if metaHash != "" {
			if seenMetaHash[metaHash] {
				continue
			}
			seenMetaHash[metaHash] = true
		}

		data := parseYAMLMap(blk.DataRaw)
		if data == nil {
			continue
		}
		typ := strField(data, "type")
		topic := strField(data, "topic")
		eventID := strField(data, "event_id")
		if typ == "" || topic == "" || eventID == "" {
			continue
		}

		// Optional Ed25519 signature check when EnrolledPubkeys are supplied.
		if len(opts.EnrolledPubkeys) > 0 {
			clientID := strField(data, "client_id")
			if pub, hasKey := opts.EnrolledPubkeys[clientID]; hasKey {
				sigB64, _ := blk.Meta["signer_sig"].(string)
				sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
				if err != nil || !ed25519.Verify(pub, []byte(strings.TrimSpace(blk.DataRaw)), sigBytes) {
					return ReduceResult{}, fmt.Errorf("invalid Ed25519 signature at block %d for client %s", blk.Index, clientID)
				}
			}
		}

		key := topic + "::" + eventID
		switch typ {
		case "open":
			if _, exists := res.Events[key]; exists {
				continue
			}
			intent := strField(data, "intent")
			if intent == "" {
				intent = strings.SplitN(topic, "/", 2)[0]
			}
			qReq := intField(data, "quorum_required")
			if qReq < 1 {
				qReq = 1
			}
			tsMs := int64Field(data, "ts_ms")
			ttlMs := int64Field(data, "time_to_live_ms")
			dtl := intField(data, "distance_to_live_blocks")
			expMs := int64Field(data, "expires_at_ms")
			if expMs == 0 && tsMs > 0 && ttlMs > 0 {
				expMs = tsMs + ttlMs
			}
			st := &EventState{
				Topic:                topic,
				EventID:              eventID,
				Intent:               intent,
				Message:              strField(data, "message"),
				QuorumRequired:       qReq,
				EligibleClients:      strSliceField(data, "eligible_clients"),
				Choices:              strSliceField(data, "choices"),
				TimeToLiveMs:         ttlMs,
				DistanceToLiveBlocks: dtl,
				ExpiresAtMs:          expMs,
				Status:               "open",
			}
			res.Events[key] = st
			res.EventsByID[eventID] = st

		case "cancel":
			st := res.Events[key]
			if st == nil || st.Status == "committed" || st.Status == "cancelled" {
				continue
			}
			st.Status = "cancelled"
			st.CancelReason = strField(data, "reason")
			st.CancelledBy = strField(data, "client_id")

		case "commit":
			st := res.Events[key]
			if st == nil || st.Status == "committed" || st.Status == "cancelled" {
				continue
			}
			st.Status = "committed"
			st.Commit = &CommitRecord{
				Topic:         topic,
				EventID:       eventID,
				Intent:        strField(data, "intent"),
				Outcome:       strField(data, "outcome"),
				QuorumID:      strField(data, "quorum_id"),
				TurnHashes:    strSliceField(data, "turn_hashes"),
				Actors:        strSliceField(data, "actors"),
				CommittedAtMs: int64Field(data, "committed_at_ms"),
				BlockIndex:    blk.Index,
				MetaHash:      metaHash,
				OnChain:       true,
			}

		case "key_turn":
			st := res.Events[key]
			if st == nil {
				continue
			}
			clientID := strField(data, "client_id")
			if st.Status == "committed" || st.Status == "cancelled" {
				st.RejectedTurns = append(st.RejectedTurns, RejectedTurn{BlockIndex: blk.Index, ClientID: clientID, Reason: "event_closed"})
				continue
			}
			if len(st.EligibleClients) > 0 && !containsString(st.EligibleClients, clientID) {
				st.RejectedTurns = append(st.RejectedTurns, RejectedTurn{BlockIndex: blk.Index, ClientID: clientID, Reason: "ineligible_client"})
				continue
			}
			proof := strField(data, "proof_sha256")
			replayKey := clientID + "|" + proof + "|" + topic
			if proof != "" && seenReplay[replayKey] {
				st.RejectedTurns = append(st.RejectedTurns, RejectedTurn{BlockIndex: blk.Index, ClientID: clientID, Reason: "replay_detected"})
				continue
			}
			if hasClientTurn(st.ValidTurns, clientID) {
				st.RejectedTurns = append(st.RejectedTurns, RejectedTurn{BlockIndex: blk.Index, ClientID: clientID, Reason: "duplicate_client"})
				continue
			}

			tsMs := int64Field(data, "ts_ms")
			rxMs := int64Field(data, "received_at_ms")
			effTs := effectiveTimestamp(tsMs, rxMs, skewTol)
			if st.ExpiresAtMs > 0 && effTs > st.ExpiresAtMs {
				st.RejectedTurns = append(st.RejectedTurns, RejectedTurn{BlockIndex: blk.Index, ClientID: clientID, Reason: "expired"})
				continue
			}

			if proof != "" {
				seenReplay[replayKey] = true
			}
			choice := strField(data, "choice")
			if choice == "" {
				choice = st.Intent
			}
			turn := TurnRecord{
				Topic:                topic,
				EventID:              eventID,
				Intent:               st.Intent,
				Choice:               choice,
				ClientID:             clientID,
				ProofSHA256:          proof,
				TimestampMs:          tsMs,
				ReceivedAtMs:         rxMs,
				EffectiveTsMs:        effTs,
				TimeToLiveMs:         int64Field(data, "time_to_live_ms"),
				DistanceToLiveBlocks: intField(data, "distance_to_live_blocks"),
				BlockIndex:           blk.Index,
				MetaHash:             metaHash,
			}
			st.ValidTurns = append(st.ValidTurns, turn)
			st.Status = "awaiting_keys"

			if commit := evaluateQuorum(st, choice); commit != nil {
				st.Status = "committed"
				st.Commit = commit
			}
		}
	}

	// Post-pass: mark timed-out events when evaluation clock exceeds expires_at_ms or turns timed out.
	for _, st := range res.Events {
		if st.Status == "open" || st.Status == "awaiting_keys" {
			if opts.NowMs > 0 && st.ExpiresAtMs > 0 && opts.NowMs > st.ExpiresAtMs {
				st.Status = "timed_out"
			} else if len(st.RejectedTurns) > 0 && allRejectedExpired(st.RejectedTurns) {
				st.Status = "timed_out"
			}
		}
	}

	return res, nil
}

// ResolveCompetingForks selects the canonical winner among competing valid chain branches for quorumID.
func ResolveCompetingForks(branches []string, quorumID string) (ForkWinner, error) {
	if len(branches) == 0 {
		return ForkWinner{}, errors.New("no branches supplied")
	}
	best := ForkWinner{BranchIndex: -1}
	for i, raw := range branches {
		report, err := yamlchain.VerifyReader(strings.NewReader(raw))
		if err != nil || !report.Valid {
			continue
		}
		blocks, err := parseBlocksFromString(raw)
		if err != nil || len(blocks) == 0 {
			continue
		}
		var commitHash string
		for _, blk := range blocks {
			data := parseYAMLMap(blk.DataRaw)
			if strField(data, "type") == "commit" && strField(data, "quorum_id") == quorumID {
				commitHash, _ = blk.Meta["meta_hash"].(string)
				break
			}
		}
		if commitHash == "" {
			continue
		}
		tipHash, _ := blocks[len(blocks)-1].Meta["meta_hash"].(string)
		cand := ForkWinner{
			BranchIndex:    i,
			ChainLength:    len(blocks),
			CommitMetaHash: commitHash,
			TipMetaHash:    tipHash,
		}
		if best.BranchIndex == -1 || isBetterBranch(cand, best) {
			best = cand
		}
	}
	if best.BranchIndex == -1 {
		return ForkWinner{}, fmt.Errorf("no valid branch contains commit for quorum_id %s", quorumID)
	}
	return best, nil
}

func isBetterBranch(cand, cur ForkWinner) bool {
	if cand.ChainLength != cur.ChainLength {
		return cand.ChainLength > cur.ChainLength
	}
	if cand.CommitMetaHash != cur.CommitMetaHash {
		return cand.CommitMetaHash < cur.CommitMetaHash
	}
	return cand.TipMetaHash < cur.TipMetaHash
}

func evaluateQuorum(st *EventState, choice string) *CommitRecord {
	var matching []TurnRecord
	for _, t := range st.ValidTurns {
		if t.Choice == choice {
			matching = append(matching, t)
		}
	}
	m := st.QuorumRequired
	if len(matching) < m {
		return nil
	}

	// Search combinations of size M (ordered chronologically) for any subset satisfying both DTL and TTL.
	var bestSubset []TurnRecord
	var comb func(start int, cur []TurnRecord)
	comb = func(start int, cur []TurnRecord) {
		if bestSubset != nil {
			return
		}
		if len(cur) == m {
			if subsetSatisfiesBounds(st, cur) {
				bestSubset = append([]TurnRecord(nil), cur...)
			}
			return
		}
		for i := start; i <= len(matching)-(m-len(cur)); i++ {
			comb(i+1, append(cur, matching[i]))
		}
	}
	comb(0, make([]TurnRecord, 0, m))
	if bestSubset == nil {
		return nil
	}

	turnHashes := make([]string, 0, m)
	actors := make([]string, 0, m)
	var maxTs int64
	var maxIdx int
	for _, t := range bestSubset {
		turnHashes = append(turnHashes, t.MetaHash)
		actors = append(actors, t.ClientID)
		if t.EffectiveTsMs > maxTs {
			maxTs = t.EffectiveTsMs
		}
		if t.BlockIndex > maxIdx {
			maxIdx = t.BlockIndex
		}
	}
	sort.Strings(turnHashes)
	sort.Strings(actors)
	quorumID := ComputeQuorumID(st.Topic, st.EventID, st.Intent, choice, turnHashes)
	return &CommitRecord{
		Topic:         st.Topic,
		EventID:       st.EventID,
		Intent:        st.Intent,
		Outcome:       choice,
		QuorumID:      quorumID,
		TurnHashes:    turnHashes,
		Actors:        actors,
		CommittedAtMs: maxTs,
		BlockIndex:    maxIdx,
		OnChain:       false,
	}
}

func subsetSatisfiesBounds(st *EventState, subset []TurnRecord) bool {
	if len(subset) == 0 {
		return false
	}
	minBlk, maxBlk := subset[0].BlockIndex, subset[0].BlockIndex
	minTs, maxTs := subset[0].EffectiveTsMs, subset[0].EffectiveTsMs
	effDTL := st.DistanceToLiveBlocks
	effTTL := st.TimeToLiveMs

	seenClients := make(map[string]bool, len(subset))
	for _, t := range subset {
		if seenClients[t.ClientID] {
			return false
		}
		seenClients[t.ClientID] = true
		if t.BlockIndex < minBlk {
			minBlk = t.BlockIndex
		}
		if t.BlockIndex > maxBlk {
			maxBlk = t.BlockIndex
		}
		if t.EffectiveTsMs < minTs {
			minTs = t.EffectiveTsMs
		}
		if t.EffectiveTsMs > maxTs {
			maxTs = t.EffectiveTsMs
		}
		if t.DistanceToLiveBlocks > 0 && (effDTL <= 0 || t.DistanceToLiveBlocks < effDTL) {
			effDTL = t.DistanceToLiveBlocks
		}
		if t.TimeToLiveMs > 0 && (effTTL <= 0 || t.TimeToLiveMs < effTTL) {
			effTTL = t.TimeToLiveMs
		}
		if st.ExpiresAtMs > 0 && t.EffectiveTsMs > st.ExpiresAtMs {
			return false
		}
	}

	if effDTL > 0 && (maxBlk-minBlk) > effDTL {
		return false
	}
	if effTTL > 0 && (maxTs-minTs) > effTTL {
		return false
	}
	return true
}

func effectiveTimestamp(tsMs, rxMs, skewTolMs int64) int64 {
	if tsMs == 0 {
		return rxMs
	}
	if rxMs > 0 && int64(math.Abs(float64(rxMs-tsMs))) > skewTolMs {
		return rxMs
	}
	return tsMs
}

func allRejectedExpired(rejected []RejectedTurn) bool {
	for _, r := range rejected {
		if r.Reason == "expired" {
			return true
		}
	}
	return false
}

func hasClientTurn(turns []TurnRecord, clientID string) bool {
	for _, t := range turns {
		if t.ClientID == clientID {
			return true
		}
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func parseBlocksFromString(content string) ([]yamlchain.Block, error) {
	docs := yamlchain.SplitRawDocuments(content)
	if len(docs) == 0 {
		return nil, nil
	}
	if len(docs)%2 != 0 {
		return nil, fmt.Errorf("odd document count (%d)", len(docs))
	}
	count := len(docs) / 2
	blocks := make([]yamlchain.Block, 0, count)
	for i := range count {
		metaMap := parseMetaRoot(docs[2*i+1])
		blocks = append(blocks, yamlchain.Block{
			Index:   i,
			DataRaw: docs[2*i],
			MetaRaw: docs[2*i+1],
			Meta:    metaMap,
		})
	}
	return blocks, nil
}

func parseMetaRoot(metaDoc string) map[string]any {
	var top map[string]any
	if err := yaml.Unmarshal([]byte(metaDoc), &top); err != nil {
		return nil
	}
	m, _ := top[yamlchain.MetaRootKey].(map[string]any)
	return m
}

func parseYAMLMap(raw string) map[string]any {
	var m map[string]any
	if err := yaml.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

func strField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return s
	default:
		return fmt.Sprint(s)
	}
}

func intField(m map[string]any, key string) int {
	return int(int64Field(m, key))
}

func int64Field(m map[string]any, key string) int64 {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case uint64:
		return int64(n)
	case float64:
		return int64(n)
	case string:
		p, _ := strconv.ParseInt(n, 10, 64)
		return p
	default:
		return 0
	}
}

func strSliceField(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		out = append(out, fmt.Sprint(item))
	}
	return out
}
