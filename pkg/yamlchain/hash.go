package yamlchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// SHA256Hex computes the lowercase hex-encoded SHA-256 digest of text.
func SHA256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// DeterministicMetaHash computes the SHA-256 hash of a metadata map,
// excluding "meta_hash", with recursively sorted keys and no HTML escaping,
// matching JavaScript's sha256(JSON.stringify(sortedObj)).
func DeterministicMetaHash(meta map[string]any) (string, error) {
	filtered := make(map[string]any, len(meta))
	for k, v := range meta {
		if k == "meta_hash" {
			continue
		}
		filtered[k] = canonicalizeValue(v)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(filtered); err != nil {
		return "", fmt.Errorf("encode canonical metadata json: %w", err)
	}

	// json.Encoder.Encode appends a single trailing newline; strip it to match JSON.stringify.
	canonical := strings.TrimSuffix(buf.String(), "\n")
	return SHA256Hex(canonical), nil
}

func canonicalizeValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, inner := range val {
			out[k] = canonicalizeValue(inner)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, inner := range val {
			out[i] = canonicalizeValue(inner)
		}
		return out
	default:
		return val
	}
}
