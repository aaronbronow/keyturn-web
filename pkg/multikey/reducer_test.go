package multikey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

type expectedFixture struct {
	File            string   `json:"file"`
	EventID         string   `json:"event_id"`
	Status          string   `json:"status"`
	Outcome         string   `json:"outcome"`
	QuorumID        string   `json:"quorum_id"`
	Actors          []string `json:"actors"`
	TurnHashes      []string `json:"turn_hashes"`
	RejectedReasons []string `json:"rejected_reasons"`
	ForkWinnerIndex *int     `json:"fork_winner_index"`
	ForkCommitHash  string   `json:"fork_commit_hash"`
}

func TestGoldenMultiKeyFixtures(t *testing.T) {
	rawManifest, err := os.ReadFile(filepath.Join("testdata", "expected.json"))
	if err != nil {
		t.Fatalf("read expected.json: %v", err)
	}
	var cases []expectedFixture
	if err := json.Unmarshal(rawManifest, &cases); err != nil {
		t.Fatalf("decode expected.json: %v", err)
	}
	if len(cases) != 8 {
		t.Fatalf("expected 8 golden fixtures, got %d", len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.File, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tc.File))
			if err != nil {
				t.Fatalf("read %s: %v", tc.File, err)
			}

			if tc.ForkWinnerIndex != nil {
				var forkDoc struct {
					QuorumID string `yaml:"quorum_id"`
					BranchA  string `yaml:"branch_a"`
					BranchB  string `yaml:"branch_b"`
				}
				if err := yaml.Unmarshal(raw, &forkDoc); err != nil {
					t.Fatalf("unmarshal fork fixture: %v", err)
				}
				winner, err := ResolveCompetingForks([]string{forkDoc.BranchA, forkDoc.BranchB}, forkDoc.QuorumID)
				if err != nil {
					t.Fatalf("ResolveCompetingForks: %v", err)
				}
				if winner.BranchIndex != *tc.ForkWinnerIndex {
					t.Fatalf("winner index=%d, want %d", winner.BranchIndex, *tc.ForkWinnerIndex)
				}
				if winner.CommitMetaHash != tc.ForkCommitHash {
					t.Fatalf("commit hash=%s, want %s", winner.CommitMetaHash, tc.ForkCommitHash)
				}
				return
			}

			res, err := ReduceYAML(string(raw), ReduceOptions{})
			if err != nil {
				t.Fatalf("ReduceYAML(%s): %v", tc.File, err)
			}
			st := res.EventsByID[tc.EventID]
			if st == nil {
				t.Fatalf("event %s not found in reduced result", tc.EventID)
			}
			if st.Status != tc.Status {
				t.Fatalf("status=%q, want %q", st.Status, tc.Status)
			}
			if tc.Status == "committed" {
				if st.Commit == nil {
					t.Fatalf("expected non-nil Commit")
				}
				if st.Commit.Outcome != tc.Outcome {
					t.Fatalf("outcome=%q, want %q", st.Commit.Outcome, tc.Outcome)
				}
				if st.Commit.QuorumID != tc.QuorumID {
					t.Fatalf("quorum_id=%q, want %q", st.Commit.QuorumID, tc.QuorumID)
				}
				if !reflect.DeepEqual(st.Commit.Actors, tc.Actors) {
					t.Fatalf("actors=%v, want %v", st.Commit.Actors, tc.Actors)
				}
				if !reflect.DeepEqual(st.Commit.TurnHashes, tc.TurnHashes) {
					t.Fatalf("turn_hashes=%v, want %v", st.Commit.TurnHashes, tc.TurnHashes)
				}
			} else if st.Commit != nil {
				t.Fatalf("expected nil Commit for status %s, got %+v", tc.Status, st.Commit)
			}

			if len(tc.RejectedReasons) > 0 {
				var got []string
				for _, r := range st.RejectedTurns {
					got = append(got, r.Reason)
				}
				if !reflect.DeepEqual(got, tc.RejectedReasons) {
					t.Fatalf("rejected_reasons=%v, want %v", got, tc.RejectedReasons)
				}
			}
		})
	}
}

func TestTamperedChainAndSignatureEnforcement(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "01-valid-2of2-unlock.yaml"))
	if err != nil {
		t.Fatalf("read 01: %v", err)
	}
	tampered := strings.Replace(string(raw), "Unlock rack-01", "Unlock rack-99", 1)
	if _, err := ReduceYAML(tampered, ReduceOptions{}); err == nil {
		t.Fatalf("expected ReduceYAML to reject tampered chain")
	}

	// Verify enrolled Ed25519 pubkey rejects unsigned or forged blocks.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, err = ReduceYAML(string(raw), ReduceOptions{
		EnrolledPubkeys: map[string]ed25519.PublicKey{"android-a": pub},
	})
	if err == nil {
		t.Fatalf("expected ReduceYAML to reject missing/invalid Ed25519 signature when EnrolledPubkeys set")
	}

	// Verify signed block passes.
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	chainFile := filepath.Join(t.TempDir(), "signed.yaml")
	_, _ = yamlchain.Init(chainFile, "type: node_genesis\n", "", nil)
	openDoc := "topic: approve/test\ntype: open\nevent_id: evt_sig\nintent: approve\nclient_id: dev-1\nquorum_required: 1\nts_ms: 1766705700000\ntime_to_live_ms: 30000\ndistance_to_live_blocks: 4\nexpires_at_ms: 1766705730000\n"
	openSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, []byte(strings.TrimSpace(openDoc))))
	_, _ = yamlchain.Append(chainFile, openDoc, map[string]any{"signer_sig": openSig})

	turnDoc := "topic: approve/test\ntype: key_turn\nevent_id: evt_sig\nintent: approve\nchoice: approve\nclient_id: dev-1\nproof_sha256: p1\nts_ms: 1766705701000\nreceived_at_ms: 1766705701050\ntime_to_live_ms: 30000\ndistance_to_live_blocks: 4\n"
	turnSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, []byte(strings.TrimSpace(turnDoc))))
	_, _ = yamlchain.Append(chainFile, turnDoc, map[string]any{"signer_sig": turnSig})

	signedBytes, _ := os.ReadFile(chainFile)
	res, err := ReduceYAML(string(signedBytes), ReduceOptions{
		EnrolledPubkeys: map[string]ed25519.PublicKey{"dev-1": pub2},
	})
	if err != nil {
		t.Fatalf("expected signed chain to verify, got %v", err)
	}
	if res.EventsByID["evt_sig"].Status != "committed" {
		t.Fatalf("expected committed, got %s", res.EventsByID["evt_sig"].Status)
	}
}

func TestSegmentBudgetAndTrailingWindow(t *testing.T) {
	blocks := make([]yamlchain.Block, 0, 1030)
	for i := range 1002 {
		blocks = append(blocks, yamlchain.Block{
			Index:   i,
			DataRaw: "type: key_turn\n",
			Meta:    map[string]any{"prev_meta_hash": "prev_" + string(rune('a'+(i%26)))},
		})
	}
	for i := 1002; i < 1030; i++ {
		blocks = append(blocks, yamlchain.Block{
			Index:   i,
			DataRaw: "type: acl_updated\n",
			Meta:    map[string]any{"prev_meta_hash": "ctrl_prev"},
		})
	}
	budget := CheckSegmentBudget(blocks)
	if !budget.DataLimitReached || !budget.ShouldTriggerRollover || !budget.SegmentFull {
		t.Fatalf("unexpected budget: %+v", budget)
	}
	if budget.DataBlocks != 1002 || budget.ControlBlocks != 28 {
		t.Fatalf("unexpected counts: %+v", budget)
	}

	win := RetainTrailingWindow(blocks, MaxSegmentBlocks)
	if len(win.Blocks) != MaxSegmentBlocks {
		t.Fatalf("retained=%d, want %d", len(win.Blocks), MaxSegmentBlocks)
	}
	if win.TrimmedCount != 6 || win.AnchorIndex != 6 {
		t.Fatalf("unexpected window anchor: %+v", win)
	}
}
