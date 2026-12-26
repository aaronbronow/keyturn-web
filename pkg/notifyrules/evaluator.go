package notifyrules

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

const MaxRenderedFieldLen = 140

var templateVarRe = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}`)

// Rule matches the declarative schema in NOTIFICATIONS-SPEC.md Section 4.2.
type Rule struct {
	ID            string            `yaml:"id" json:"id"`
	Enabled       bool              `yaml:"enabled" json:"enabled"`
	Ledgers       []string          `yaml:"ledgers" json:"ledgers"`
	Match         map[string]any    `yaml:"match" json:"match"`
	Channel       string            `yaml:"channel" json:"channel"`
	TitleTemplate string            `yaml:"title_template" json:"title_template"`
	BodyTemplate  string            `yaml:"body_template" json:"body_template"`
	Actions       []string          `yaml:"actions" json:"actions"`
	CooldownSec   int               `yaml:"cooldown_sec" json:"cooldown_sec"`
}

// NotificationEvent is emitted when a verified newly synced block matches an enabled Rule.
type NotificationEvent struct {
	RuleID     string   `json:"rule_id"`
	LedgerID   string   `json:"ledger_id"`
	BlockIndex int      `json:"block_index"`
	MetaHash   string   `json:"meta_hash"`
	Channel    string   `json:"channel"`
	Title      string   `json:"title"`
	Body       string   `json:"body"`
	Actions    []string `json:"actions,omitempty"`
}

// CursorState tracks per-ledger evaluation progress and deduplication keys.
type CursorState struct {
	LastEvaluatedBlockIndex int             `json:"last_evaluated_block_index"`
	SeenKeys                map[string]bool `json:"seen_keys"` // "<rule_id>::<meta_hash>"
}

// EvaluateResult returns emitted notifications plus the atomically advanced cursor state.
type EvaluateResult struct {
	Notifications []NotificationEvent
	NextState     CursorState
}

// DefaultRules returns the three built-in rules from NOTIFICATIONS-SPEC.md Section 4.2.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:            "notify-agent-birth",
			Enabled:       true,
			Ledgers:       []string{"*"},
			Match:         map[string]any{"type": "agent_birth"},
			Channel:       "otp_prompts",
			TitleTemplate: "New agent created: {{display_name}}",
			BodyTemplate:  "{{handle}} on {{ledger_label}} (parent: {{parent.id}})",
			Actions:       []string{"inspect", "suspend_agent"},
		},
		{
			ID:            "notify-acl-widened",
			Enabled:       true,
			Ledgers:       []string{"*"},
			Match:         map[string]any{"type": "acl_updated"},
			Channel:       "unlock_quorum",
			TitleTemplate: "Permissions updated on {{ledger_label}}",
			BodyTemplate:  "{{target_id}} granted {{permissions}}",
			Actions:       []string{"inspect"},
		},
		{
			ID:            "notify-multikey-commit",
			Enabled:       true,
			Ledgers:       []string{"*"},
			Match:         map[string]any{"type": "commit", "intent": "unlock"},
			Channel:       "aicomputer_status",
			TitleTemplate: "Timed lock completed",
			BodyTemplate:  "{{topic}} committed by {{actors}}",
			Actions:       []string{"inspect"},
		},
	}
}

// Evaluate runs rules over newly synced verified blocks with backfill suppression and deduplication.
func Evaluate(
	ledgerID string,
	ledgerLabel string,
	blocks []yamlchain.Block,
	rules []Rule,
	state CursorState,
	isInitialBackfill bool,
) EvaluateResult {
	nextSeen := make(map[string]bool, len(state.SeenKeys))
	for k, v := range state.SeenKeys {
		nextSeen[k] = v
	}

	tipIndex := state.LastEvaluatedBlockIndex
	for _, blk := range blocks {
		if blk.Index > tipIndex {
			tipIndex = blk.Index
		}
	}

	// Backfill suppression: pairing a ledger with historical blocks advances cursor without spamming.
	if isInitialBackfill {
		return EvaluateResult{
			Notifications: nil,
			NextState: CursorState{
				LastEvaluatedBlockIndex: tipIndex,
				SeenKeys:                nextSeen,
			},
		}
	}

	var emitted []NotificationEvent
	maxCursor := state.LastEvaluatedBlockIndex

	for _, blk := range blocks {
		if blk.Index <= state.LastEvaluatedBlockIndex {
			continue
		}
		if blk.Index > maxCursor {
			maxCursor = blk.Index
		}
		data := parseMap(blk.DataRaw)
		if data == nil {
			continue
		}
		metaHash, _ := blk.Meta["meta_hash"].(string)

		for _, rule := range rules {
			if !rule.Enabled || !ledgerMatches(rule.Ledgers, ledgerID) {
				continue
			}
			if !matchCriteria(data, rule.Match) {
				continue
			}
			dedupeKey := rule.ID + "::" + metaHash
			if metaHash != "" && nextSeen[dedupeKey] {
				continue
			}
			if metaHash != "" {
				nextSeen[dedupeKey] = true
			}
			emitted = append(emitted, NotificationEvent{
				RuleID:     rule.ID,
				LedgerID:   ledgerID,
				BlockIndex: blk.Index,
				MetaHash:   metaHash,
				Channel:    rule.Channel,
				Title:      renderTemplate(rule.TitleTemplate, data, ledgerLabel),
				Body:       renderTemplate(rule.BodyTemplate, data, ledgerLabel),
				Actions:    append([]string(nil), rule.Actions...),
			})
		}
	}

	return EvaluateResult{
		Notifications: emitted,
		NextState: CursorState{
			LastEvaluatedBlockIndex: maxCursor,
			SeenKeys:                nextSeen,
		},
	}
}

func ledgerMatches(allowed []string, ledgerID string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == "*" || a == ledgerID {
			return true
		}
	}
	return false
}

func matchCriteria(data map[string]any, criteria map[string]any) bool {
	if len(criteria) == 0 {
		return false
	}
	for path, expected := range criteria {
		actual, ok := lookupDotPath(data, path)
		if !ok {
			return false
		}
		if !valueMatches(actual, expected) {
			return false
		}
	}
	return true
}

func valueMatches(actual any, expected any) bool {
	actStr := scalarString(actual)
	switch exp := expected.(type) {
	case string:
		if strings.HasSuffix(exp, "*") {
			return strings.HasPrefix(actStr, strings.TrimSuffix(exp, "*"))
		}
		return actStr == exp
	case []string:
		for _, item := range exp {
			if valueMatches(actual, item) {
				return true
			}
		}
		return false
	case []any:
		for _, item := range exp {
			if valueMatches(actual, item) {
				return true
			}
		}
		return false
	default:
		return actStr == scalarString(exp)
	}
}

func lookupDotPath(data map[string]any, path string) (any, bool) {
	parts := strings.Split(path, ".")
	var cur any = data
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		val, exists := m[p]
		if !exists {
			return nil, false
		}
		cur = val
	}
	return cur, true
}

func renderTemplate(tmpl string, data map[string]any, ledgerLabel string) string {
	out := templateVarRe.ReplaceAllStringFunc(tmpl, func(match string) string {
		sub := templateVarRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return ""
		}
		key := sub[1]
		if key == "ledger_label" {
			return sanitizePlain(ledgerLabel)
		}
		val, ok := lookupDotPath(data, key)
		if !ok {
			return ""
		}
		return sanitizePlain(scalarString(val))
	})
	return sanitizePlain(out)
}

func scalarString(v any) string {
	if v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return s
	case []any:
		parts := make([]string, 0, len(s))
		for _, item := range s {
			parts = append(parts, fmt.Sprint(item))
		}
		return strings.Join(parts, ", ")
	case []string:
		return strings.Join(s, ", ")
	default:
		return fmt.Sprint(s)
	}
}

func sanitizePlain(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			b.WriteRune(' ')
		} else {
			b.WriteRune(r)
		}
	}
	clean := strings.TrimSpace(b.String())
	if len(clean) > MaxRenderedFieldLen {
		return clean[:MaxRenderedFieldLen]
	}
	return clean
}

func parseMap(raw string) map[string]any {
	var m map[string]any
	if err := yaml.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}
