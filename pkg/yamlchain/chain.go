package yamlchain

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// GenesisPrevHash is the 64-zero prev_meta_hash for a non-rollover genesis block.
	GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// SchemaVersion is the wire-format version written to $yaml-chain-meta.
	SchemaVersion = "1.0.0"
	// HashingStrategyRaw identifies raw-byte trimmed payload hashing.
	HashingStrategyRaw = "raw"
	// MetaRootKey is the root YAML key for block metadata documents.
	MetaRootKey = "$yaml-chain-meta"
)

var hex64Regex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// VerificationReport describes the outcome of verifying a YAML chain.
type VerificationReport struct {
	Valid             bool   `json:"valid"`
	Reason            string `json:"reason,omitempty"`
	BlockIndex        int    `json:"block_index,omitempty"`
	HasBlockIndex     bool   `json:"-"`
	TamperedComponent string `json:"tampered_component,omitempty"`
	Expected          any    `json:"expected,omitempty"`
	Actual            any    `json:"actual,omitempty"`
	DataText          string `json:"data_text,omitempty"`
	MetaHash          string `json:"meta_hash,omitempty"`
}

// ChainStatus summarizes the current state of a YAML chain file.
type ChainStatus struct {
	BlockCount int            `json:"block_count"`
	IsHealthy  bool           `json:"is_healthy"`
	LastBlock  map[string]any `json:"last_block"`
}

// Block represents a single [data, meta] pair in a YAML chain.
type Block struct {
	Index   int            `json:"index"`
	DataRaw string         `json:"data_raw"`
	MetaRaw string         `json:"meta_raw"`
	Meta    map[string]any `json:"meta"`
}

// Store provides concurrency-safe operations on a single YAML chain file.
type Store struct {
	path string
	mu   sync.Mutex
}

// NewStore returns a Store bound to path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Path returns the store's backing file path.
func (s *Store) Path() string {
	return s.path
}

// Init creates a new YAML chain file with block 0.
func (s *Store) Init(initialDataText string, prevMetaHash string, customMeta map[string]any) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Init(s.path, initialDataText, prevMetaHash, customMeta)
}

// Append adds a new block to the end of the chain file.
func (s *Store) Append(dataText string, customMeta map[string]any) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Append(s.path, dataText, customMeta)
}

// Verify streams and verifies the chain file in O(1) memory.
func (s *Store) Verify() (VerificationReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return VerifyFile(s.path)
}

// Status returns the block count, health, and last block metadata.
func (s *Store) Status() (ChainStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status(s.path)
}

// ReadTail returns up to the last n blocks in chronological order.
func (s *Store) ReadTail(n int) ([]Block, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ReadTail(s.path, n)
}

// Rollover verifies the active chain, archives it to archivePath, and starts a linked chain.
func (s *Store) Rollover(archivePath string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Rollover(s.path, archivePath)
}

func isSeparatorLine(line string) bool {
	if !strings.HasPrefix(line, "---") {
		return false
	}
	return strings.TrimSpace(line[3:]) == ""
}

// SplitRawDocuments splits a chain file into raw document strings on /^---\s*$/
// after normalizing CRLF to LF, preserving comments and formatting inside documents.
func SplitRawDocuments(content string) []string {
	if strings.TrimSpace(content) == "" {
		return nil
	}

	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var docs []string
	var currentDoc []string

	for _, line := range lines {
		if isSeparatorLine(line) {
			if len(currentDoc) > 0 || len(docs) > 0 {
				docs = append(docs, strings.Join(currentDoc, "\n"))
				currentDoc = nil
			}
		} else {
			currentDoc = append(currentDoc, line)
		}
	}

	docs = append(docs, strings.Join(currentDoc, "\n"))
	return docs
}

// Init creates a new YAML chain file with a genesis block (block_index: 0).
func Init(filePath string, initialDataText string, prevMetaHash string, customMeta map[string]any) (map[string]any, error) {
	if prevMetaHash == "" {
		prevMetaHash = GenesisPrevHash
	}

	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, fmt.Errorf("create parent directory: %w", err)
	}

	trimmedData := strings.TrimSpace(initialDataText)
	cleanData := trimmedData + "\n"
	dataHash := SHA256Hex(trimmedData)

	meta := buildMeta(0, dataHash, prevMetaHash, customMeta)
	metaHash, err := DeterministicMetaHash(meta)
	if err != nil {
		return nil, err
	}
	meta["meta_hash"] = metaHash

	metaYAML, err := marshalMetaYAML(meta)
	if err != nil {
		return nil, err
	}

	fileContent := cleanData + "---\n" + metaYAML + "\n"
	if err := os.WriteFile(filePath, []byte(fileContent), 0o644); err != nil {
		return nil, fmt.Errorf("write chain file: %w", err)
	}
	return meta, nil
}

// Append adds a new block to an existing YAML chain file.
func Append(filePath string, dataText string, customMeta map[string]any) (map[string]any, error) {
	rawBytes, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("file not found: %s (run init first)", filePath)
		}
		return nil, err
	}

	fileContent := string(rawBytes)
	docs := SplitRawDocuments(fileContent)
	if len(docs) == 0 {
		return nil, fmt.Errorf("file is empty: %s (run init first)", filePath)
	}
	if len(docs)%2 != 0 {
		return nil, fmt.Errorf("chain is malformed: expected an even number of documents, found %d", len(docs))
	}

	lastMetaDocStr := docs[len(docs)-1]
	lastMeta, err := parseMetaDoc(lastMetaDocStr)
	if err != nil {
		return nil, fmt.Errorf("parse previous metadata block: %w", err)
	}

	lastHash, ok := lastMeta["meta_hash"].(string)
	if !ok || lastHash == "" {
		return nil, errors.New("failed to parse previous metadata block signature")
	}

	lastIndex, ok := asInt(lastMeta["block_index"])
	if !ok {
		return nil, errors.New("failed to parse previous block_index")
	}

	trimmedData := strings.TrimSpace(dataText)
	cleanData := trimmedData + "\n"
	dataHash := SHA256Hex(trimmedData)

	meta := buildMeta(lastIndex+1, dataHash, lastHash, customMeta)
	metaHash, err := DeterministicMetaHash(meta)
	if err != nil {
		return nil, err
	}
	meta["meta_hash"] = metaHash

	metaYAML, err := marshalMetaYAML(meta)
	if err != nil {
		return nil, err
	}

	separator := "---\n"
	if !strings.HasSuffix(fileContent, "\n") {
		separator = "\n---\n"
	}
	appendContent := separator + cleanData + "---\n" + metaYAML + "\n"

	f, err := os.OpenFile(filePath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open chain file for append: %w", err)
	}
	defer f.Close()

	if _, err := f.WriteString(appendContent); err != nil {
		return nil, fmt.Errorf("append block: %w", err)
	}
	return meta, nil
}

// VerifyFile verifies a YAML chain file on disk using O(1) streaming memory.
func VerifyFile(filePath string) (VerificationReport, error) {
	f, err := os.Open(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return VerificationReport{
				Valid:             false,
				Reason:            fmt.Sprintf("File not found: %s", filePath),
				TamperedComponent: "structure",
			}, nil
		}
		return VerificationReport{}, err
	}
	defer f.Close()

	return VerifyReader(f)
}

// VerifyReader streams and verifies a YAML chain from r in O(1) memory.
func VerifyReader(r io.Reader) (VerificationReport, error) {
	reader := bufio.NewReader(r)

	blockIndex := 0
	isDataDoc := true
	var currentLines []string
	expectedPrevHash := GenesisPrevHash
	docsCount := 0
	currentBlockData := ""
	seenNonSpace := false

	for {
		rawLine, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return VerificationReport{}, fmt.Errorf("read chain stream: %w", readErr)
		}

		if len(rawLine) > 0 {
			line := strings.TrimSuffix(rawLine, "\n")
			line = strings.TrimSuffix(line, "\r")
			if strings.TrimSpace(line) != "" {
				seenNonSpace = true
			}

			if isSeparatorLine(line) {
				if len(currentLines) > 0 || docsCount > 0 {
					docsCount++
					currentDocStr := strings.Join(currentLines, "\n")
					currentLines = nil

					if isDataDoc {
						currentBlockData = currentDocStr
						isDataDoc = false
					} else {
						report := verifySingleBlock(blockIndex, currentBlockData, currentDocStr, expectedPrevHash)
						if !report.Valid {
							return report, nil
						}
						expectedPrevHash = report.MetaHash
						blockIndex++
						isDataDoc = true
					}
				}
			} else {
				currentLines = append(currentLines, line)
			}
		}

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	if !seenNonSpace && docsCount == 0 {
		return VerificationReport{
			Valid:             false,
			Reason:            "File is completely empty.",
			TamperedComponent: "structure",
		}, nil
	}

	if len(currentLines) > 0 || docsCount > 0 {
		docsCount++
		currentDocStr := strings.Join(currentLines, "\n")
		if isDataDoc {
			return VerificationReport{
				Valid:             false,
				Reason:            "Chain structure is malformed. Expected pairs of [data, meta] documents, but found odd count.",
				TamperedComponent: "structure",
			}, nil
		}
		report := verifySingleBlock(blockIndex, currentBlockData, currentDocStr, expectedPrevHash)
		if !report.Valid {
			return report, nil
		}
	}

	if docsCount == 0 {
		return VerificationReport{
			Valid:             false,
			Reason:            "File is completely empty.",
			TamperedComponent: "structure",
		}, nil
	}

	if docsCount%2 != 0 {
		return VerificationReport{
			Valid:             false,
			Reason:            fmt.Sprintf("Chain structure is malformed. Expected pairs of [data, meta] documents, but found %d total documents.", docsCount),
			TamperedComponent: "structure",
		}, nil
	}

	return VerificationReport{Valid: true}, nil
}

// Status returns the block count, health, and last block metadata for filePath.
func Status(filePath string) (ChainStatus, error) {
	rawBytes, err := os.ReadFile(filePath)
	if err != nil {
		return ChainStatus{}, err
	}

	docs := SplitRawDocuments(string(rawBytes))
	if len(docs) == 0 {
		return ChainStatus{BlockCount: 0, IsHealthy: false, LastBlock: nil}, nil
	}

	blockCount := len(docs) / 2
	isHealthy := len(docs)%2 == 0

	var lastBlock map[string]any
	if isHealthy && blockCount > 0 {
		meta, err := parseMetaDoc(docs[len(docs)-1])
		if err == nil {
			lastBlock = meta
		}
	}

	return ChainStatus{
		BlockCount: blockCount,
		IsHealthy:  isHealthy,
		LastBlock:  lastBlock,
	}, nil
}

// ReadBlocks parses and returns all blocks in filePath.
func ReadBlocks(filePath string) ([]Block, error) {
	rawBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	docs := SplitRawDocuments(string(rawBytes))
	if len(docs) == 0 {
		return nil, nil
	}
	if len(docs)%2 != 0 {
		return nil, fmt.Errorf("chain structure is malformed: odd document count (%d)", len(docs))
	}

	blockCount := len(docs) / 2
	blocks := make([]Block, 0, blockCount)
	for i := range blockCount {
		dataRaw := docs[2*i]
		metaRaw := docs[2*i+1]
		meta, err := parseMetaDoc(metaRaw)
		if err != nil {
			return nil, fmt.Errorf("parse metadata at block %d: %w", i, err)
		}
		blocks = append(blocks, Block{
			Index:   i,
			DataRaw: dataRaw,
			MetaRaw: metaRaw,
			Meta:    meta,
		})
	}
	return blocks, nil
}

// ReadTail returns up to the last n blocks in chronological order.
func ReadTail(filePath string, n int) ([]Block, error) {
	if n <= 0 {
		return nil, nil
	}
	blocks, err := ReadBlocks(filePath)
	if err != nil {
		return nil, err
	}
	if len(blocks) <= n {
		return blocks, nil
	}
	return blocks[len(blocks)-n:], nil
}

// Rollover verifies filePath, moves it to archivePath, and initializes a new
// chain at filePath whose genesis block links back to the archived terminal meta_hash.
func Rollover(filePath string, archivePath string) (map[string]any, error) {
	report, err := VerifyFile(filePath)
	if err != nil {
		return nil, err
	}
	if !report.Valid {
		return nil, fmt.Errorf("cannot rollover an invalid or tampered chain: %s", report.Reason)
	}

	status, err := Status(filePath)
	if err != nil {
		return nil, err
	}
	if status.BlockCount == 0 || status.LastBlock == nil {
		return nil, errors.New("cannot rollover an empty chain")
	}

	terminalHash, _ := status.LastBlock["meta_hash"].(string)
	archivedTimestamp, _ := status.LastBlock["timestamp"].(string)

	if err := os.MkdirAll(filepath.Dir(archivePath), 0o755); err != nil {
		return nil, fmt.Errorf("create archive directory: %w", err)
	}
	if err := os.Rename(filePath, archivePath); err != nil {
		return nil, fmt.Errorf("archive chain file: %w", err)
	}

	bridgePayload := map[string]any{
		"version": SchemaVersion,
		"genesis_rollover": map[string]any{
			"archived_chain":       filepath.Base(archivePath),
			"terminal_meta_hash":   terminalHash,
			"archived_block_count": status.BlockCount,
			"archived_timestamp":   archivedTimestamp,
		},
	}

	payloadBytes, err := yaml.Marshal(bridgePayload)
	if err != nil {
		return nil, fmt.Errorf("marshal rollover payload: %w", err)
	}

	meta, err := Init(filePath, string(payloadBytes), terminalHash, nil)
	if err != nil {
		// Best-effort rollback if init fails after rename.
		_ = os.Rename(archivePath, filePath)
		return nil, err
	}
	return meta, nil
}

func verifySingleBlock(i int, dataDocStr string, metaDocStr string, expectedPrevHash string) VerificationReport {
	meta, err := parseMetaDoc(metaDocStr)
	if err != nil {
		return VerificationReport{
			Valid:             false,
			Reason:            fmt.Sprintf("Failed to parse metadata document at block %d as valid YAML.", i),
			BlockIndex:        i,
			HasBlockIndex:     true,
			TamperedComponent: "meta",
		}
	}
	if meta == nil {
		return VerificationReport{
			Valid:             false,
			Reason:            fmt.Sprintf("Metadata document at block %d is missing the '%s' root key.", i, MetaRootKey),
			BlockIndex:        i,
			HasBlockIndex:     true,
			TamperedComponent: "meta",
		}
	}

	// 1. Verify block index.
	actualIndex, ok := asInt(meta["block_index"])
	if !ok || actualIndex != i {
		return VerificationReport{
			Valid:             false,
			Reason:            fmt.Sprintf("Block index mismatch at block %d: metadata says index is %v.", i, meta["block_index"]),
			BlockIndex:        i,
			HasBlockIndex:     true,
			TamperedComponent: "index",
			Expected:          i,
			Actual:            meta["block_index"],
		}
	}

	// 2. Verify previous meta hash (with genesis_rollover exception on block 0).
	actualPrevHash, _ := meta["prev_meta_hash"].(string)
	if actualPrevHash != expectedPrevHash {
		if i == 0 && isRolloverPayload(dataDocStr) {
			if !hex64Regex.MatchString(actualPrevHash) {
				return VerificationReport{
					Valid:             false,
					Reason:            fmt.Sprintf("Invalid rollover prev_meta_hash format at block %d: expected 64-character SHA-256 hash, but found '%s'.", i, actualPrevHash),
					BlockIndex:        i,
					HasBlockIndex:     true,
					TamperedComponent: "chain",
				}
			}
		} else {
			return VerificationReport{
				Valid:             false,
				Reason:            fmt.Sprintf("Chain link broken at block %d: expected prev_meta_hash to be '%s', but found '%s'.", i, expectedPrevHash, actualPrevHash),
				BlockIndex:        i,
				HasBlockIndex:     true,
				TamperedComponent: "chain",
				Expected:          expectedPrevHash,
				Actual:            actualPrevHash,
			}
		}
	}

	// 3. Verify data hash.
	expectedDataHash, _ := meta["data_hash"].(string)
	computedDataHash := SHA256Hex(strings.TrimSpace(dataDocStr))
	if expectedDataHash != computedDataHash {
		return VerificationReport{
			Valid:             false,
			Reason:            fmt.Sprintf("Cryptographic mismatch in data payload at block %d: calculated hash is '%s', but metadata signature has '%s'.", i, computedDataHash, expectedDataHash),
			BlockIndex:        i,
			HasBlockIndex:     true,
			TamperedComponent: "data",
			Expected:          expectedDataHash,
			Actual:            computedDataHash,
			DataText:          dataDocStr,
		}
	}

	// 4. Verify meta_hash itself.
	actualMetaHash, _ := meta["meta_hash"].(string)
	computedMetaHash, err := DeterministicMetaHash(meta)
	if err != nil || actualMetaHash != computedMetaHash {
		return VerificationReport{
			Valid:             false,
			Reason:            fmt.Sprintf("Cryptographic mismatch in metadata signature itself at block %d: calculated signature is '%s', but block contains '%s'.", i, computedMetaHash, actualMetaHash),
			BlockIndex:        i,
			HasBlockIndex:     true,
			TamperedComponent: "meta",
			Expected:          computedMetaHash,
			Actual:            actualMetaHash,
		}
	}

	return VerificationReport{
		Valid:    true,
		MetaHash: actualMetaHash,
	}
}

func isRolloverPayload(dataDocStr string) bool {
	var parsed any
	if err := yaml.Unmarshal([]byte(dataDocStr), &parsed); err != nil {
		return false
	}
	m, ok := parsed.(map[string]any)
	if !ok || m == nil {
		return false
	}
	if val, exists := m["genesis_rollover"]; exists && isTruthy(val) {
		return true
	}
	for _, v := range m {
		if nested, ok := v.(map[string]any); ok {
			if val, exists := nested["genesis_rollover"]; exists && isTruthy(val) {
				return true
			}
		}
	}
	return false
}

func isTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch val := v.(type) {
	case bool:
		return val
	case string:
		return val != ""
	case map[string]any:
		return len(val) > 0
	default:
		return true
	}
}

func buildMeta(blockIndex int, dataHash string, prevMetaHash string, customMeta map[string]any) map[string]any {
	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	meta := map[string]any{
		"version":          SchemaVersion,
		"block_index":      blockIndex,
		"timestamp":        ts,
		"hashing_strategy": HashingStrategyRaw,
		"data_hash":        dataHash,
		"prev_meta_hash":   prevMetaHash,
	}
	maps.Copy(meta, customMeta)
	// Ensure core fields are normalized types if overridden (e.g. block_index).
	meta["block_index"] = blockIndex
	meta["data_hash"] = dataHash
	meta["prev_meta_hash"] = prevMetaHash
	if _, ok := meta["version"]; !ok {
		meta["version"] = SchemaVersion
	}
	if _, ok := meta["hashing_strategy"]; !ok {
		meta["hashing_strategy"] = HashingStrategyRaw
	}
	return meta
}

func parseMetaDoc(metaDocStr string) (map[string]any, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(metaDocStr), &root); err != nil {
		return nil, err
	}
	if root.Kind == 0 || len(root.Content) == 0 {
		return nil, nil
	}

	val := nodeToAny(root.Content[0])
	topMap, ok := val.(map[string]any)
	if !ok || topMap == nil {
		return nil, nil
	}
	metaVal, exists := topMap[MetaRootKey]
	if !exists || metaVal == nil {
		return nil, nil
	}
	metaMap, ok := metaVal.(map[string]any)
	if !ok {
		return nil, errors.New("$yaml-chain-meta is not a mapping")
	}
	return metaMap, nil
}

// nodeToAny converts a yaml.Node tree into Go values while preserving
// !!timestamp scalars as raw strings so ISO-8601 formatting never drifts.
func nodeToAny(node *yaml.Node) any {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return nil
		}
		return nodeToAny(node.Content[0])
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i].Value
			out[k] = nodeToAny(node.Content[i+1])
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			out = append(out, nodeToAny(child))
		}
		return out
	case yaml.AliasNode:
		return nodeToAny(node.Alias)
	case yaml.ScalarNode:
		switch node.Tag {
		case "!!null":
			return nil
		case "!!bool":
			b, err := strconv.ParseBool(node.Value)
			if err == nil {
				return b
			}
		case "!!int":
			n, err := strconv.ParseInt(node.Value, 0, 64)
			if err == nil {
				return n
			}
		case "!!float":
			f, err := strconv.ParseFloat(node.Value, 64)
			if err == nil {
				return f
			}
		case "!!timestamp":
			return node.Value
		}
		return node.Value
	default:
		return node.Value
	}
}

func asInt(v any) (int, bool) {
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

func marshalMetaYAML(meta map[string]any) (string, error) {
	orderedCore := []string{
		"version",
		"block_index",
		"timestamp",
		"hashing_strategy",
		"data_hash",
		"prev_meta_hash",
	}
	seen := make(map[string]bool, len(orderedCore)+1)
	for _, k := range orderedCore {
		seen[k] = true
	}
	seen["meta_hash"] = true

	var customKeys []string
	for k := range meta {
		if !seen[k] {
			customKeys = append(customKeys, k)
		}
	}
	sort.Strings(customKeys)

	innerMap := &yaml.Node{Kind: yaml.MappingNode}
	appendKV := func(k string, v any) error {
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Value: k}
		valNode, err := anyToNode(k, v)
		if err != nil {
			return err
		}
		innerMap.Content = append(innerMap.Content, keyNode, valNode)
		return nil
	}

	for _, k := range orderedCore {
		if v, ok := meta[k]; ok {
			if err := appendKV(k, v); err != nil {
				return "", err
			}
		}
	}
	for _, k := range customKeys {
		if err := appendKV(k, meta[k]); err != nil {
			return "", err
		}
	}
	if v, ok := meta["meta_hash"]; ok {
		if err := appendKV("meta_hash", v); err != nil {
			return "", err
		}
	}

	rootMap := &yaml.Node{
		Kind: yaml.MappingNode,
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Value: MetaRootKey},
			innerMap,
		},
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(rootMap); err != nil {
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func anyToNode(key string, v any) (*yaml.Node, error) {
	if s, ok := v.(string); ok {
		node := &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: s,
		}
		// Quote all-digit hashes (like 0000...0000) so YAML parsers never coerce them.
		if key == "prev_meta_hash" && s == GenesisPrevHash {
			node.Style = yaml.DoubleQuotedStyle
		}
		return node, nil
	}

	var node yaml.Node
	if err := node.Encode(v); err != nil {
		return nil, err
	}
	return &node, nil
}
