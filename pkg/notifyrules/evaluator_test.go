package notifyrules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

func makeBlock(index int, dataRaw, metaHash string) yamlchain.Block {
	return yamlchain.Block{
		Index:   index,
		DataRaw: dataRaw,
		Meta:    map[string]any{"meta_hash": metaHash},
	}
}

func TestBackfillSuppressionAndLiveRuleEvaluation(t *testing.T) {
	rules := DefaultRules()

	// 1. Pair an existing node with 500 historical blocks -> backfill suppression emits 0 alerts.
	hist := make([]yamlchain.Block, 0, 500)
	for i := range 500 {
		hist = append(hist, makeBlock(
			i,
			fmt.Sprintf("type: agent_birth\ndisplay_name: Bot %d\nhandle: bot%d@sim\nparent:\n  id: aaron\n", i, i),
			fmt.Sprintf("hash_%04d", i),
		))
	}
	initial := Evaluate("node-1", "Surf Rack", hist, rules, CursorState{LastEvaluatedBlockIndex: -1}, true)
	if len(initial.Notifications) != 0 {
		t.Fatalf("backfill should emit 0 notifications, got %d", len(initial.Notifications))
	}
	if initial.NextState.LastEvaluatedBlockIndex != 499 {
		t.Fatalf("cursor=%d, want 499", initial.NextState.LastEvaluatedBlockIndex)
	}

	// 2. Sync 3 new blocks (agent_birth, acl_updated, commit/unlock) -> emits 3 formatted notifications.
	delta := []yamlchain.Block{
		makeBlock(500, "type: agent_birth\ndisplay_name: Infra Helper\nhandle: infra@agents.sim\nparent:\n  kind: human\n  id: aaron\n", "hash_0500"),
		makeBlock(501, "type: acl_updated\ntarget_id: agt_42\npermissions:\n  - egress.allow\n  - secrets.fetch\n", "hash_0501"),
		makeBlock(502, "type: commit\nintent: unlock\ntopic: unlock/rack-01\nactors:\n  - android-a\n  - ios-b\n", "hash_0502"),
	}
	res := Evaluate("node-1", "Surf Rack", delta, rules, initial.NextState, false)
	if len(res.Notifications) != 3 {
		t.Fatalf("expected 3 notifications, got %d: %+v", len(res.Notifications), res.Notifications)
	}
	if res.Notifications[0].Title != "New agent created: Infra Helper" || res.Notifications[0].Channel != "otp_prompts" {
		t.Fatalf("unexpected notification[0]: %+v", res.Notifications[0])
	}
	if !strings.Contains(res.Notifications[0].Body, "parent: aaron") {
		t.Fatalf("expected nested dot-path parent.id in body, got %q", res.Notifications[0].Body)
	}
	if res.Notifications[1].Channel != "unlock_quorum" || !strings.Contains(res.Notifications[1].Body, "egress.allow, secrets.fetch") {
		t.Fatalf("unexpected notification[1]: %+v", res.Notifications[1])
	}
	if res.Notifications[2].Channel != "aicomputer_status" || !strings.Contains(res.Notifications[2].Body, "android-a, ios-b") {
		t.Fatalf("unexpected notification[2]: %+v", res.Notifications[2])
	}
	if res.NextState.LastEvaluatedBlockIndex != 502 {
		t.Fatalf("cursor=%d, want 502", res.NextState.LastEvaluatedBlockIndex)
	}

	// 3. Re-evaluating same blocks (even with rolled-back cursor) deduplicates by (rule_id, meta_hash).
	replayCursor := CursorState{
		LastEvaluatedBlockIndex: 499,
		SeenKeys:                res.NextState.SeenKeys,
	}
	replayed := Evaluate("node-1", "Surf Rack", delta, rules, replayCursor, false)
	if len(replayed.Notifications) != 0 {
		t.Fatalf("expected 0 duplicate notifications, got %d", len(replayed.Notifications))
	}
}

func TestPrefixGlobAndPlainTextSanitization(t *testing.T) {
	customRules := []Rule{
		{
			ID:            "approve-glob",
			Enabled:       true,
			Ledgers:       []string{"node-1"},
			Match:         map[string]any{"type": "open", "topic": "approve/*"},
			Channel:       "unlock_quorum",
			TitleTemplate: "Approve {{topic}}",
			BodyTemplate:  "{{message}}",
		},
	}
	longMsg := strings.Repeat("A", 180) + "\n\tInjected"
	blocks := []yamlchain.Block{
		makeBlock(1, fmt.Sprintf("type: open\ntopic: approve/prod-deploy\nmessage: %q\n", longMsg), "h1"),
		makeBlock(2, "type: open\ntopic: vote/rfc-7\nmessage: ignore me\n", "h2"),
	}
	res := Evaluate("node-1", "Prod", blocks, customRules, CursorState{LastEvaluatedBlockIndex: 0}, false)
	if len(res.Notifications) != 1 {
		t.Fatalf("expected 1 glob match, got %d", len(res.Notifications))
	}
	if len(res.Notifications[0].Body) > MaxRenderedFieldLen {
		t.Fatalf("body length=%d exceeded %d", len(res.Notifications[0].Body), MaxRenderedFieldLen)
	}
	if strings.ContainsAny(res.Notifications[0].Body, "\n\t\r") {
		t.Fatalf("body still contains control chars: %q", res.Notifications[0].Body)
	}
}
