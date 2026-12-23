package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/aaronbronow/keyturn/pkg/yamlchain"
)

type metaFlag []string

func (m *metaFlag) String() string { return strings.Join(*m, ",") }
func (m *metaFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "init":
		runInitOrAppend(true, os.Args[2:])
	case "append":
		runInitOrAppend(false, os.Args[2:])
	case "verify", "check":
		runVerify(os.Args[2:])
	case "status":
		runStatus(os.Args[2:])
	case "show":
		runShow(os.Args[2:])
	case "rollover":
		runRollover(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
	default:
		// Shortcut: if first arg is an existing file, verify it.
		if info, err := os.Stat(cmd); err == nil && !info.IsDir() {
			runVerify(os.Args[1:])
			return
		}
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`yamlchain - Cryptographic multi-document YAML chain CLI (v1.0)

Usage:
  yamlchain init <file> [-d <yaml> | -f <path>] [--meta k=v ...]
  yamlchain append <file> [-d <yaml> | -f <path>] [--meta k=v ...]
  yamlchain verify <file>
  yamlchain <file>
  yamlchain status <file> [--json]
  yamlchain show <file> <block-index>
  yamlchain rollover <file> --archive <archive-file>`)
}

func runInitOrAppend(isInit bool, args []string) {
	fs := flag.NewFlagSet("write", flag.ExitOnError)
	dataStr := fs.String("d", "", "Inline YAML payload")
	fileStr := fs.String("f", "", "Read payload from file")
	var metas metaFlag
	fs.Var(&metas, "meta", "Custom metadata key=value (repeatable)")

	filePath, restArgs := extractPositional(args)
	if err := fs.Parse(restArgs); err != nil {
		os.Exit(1)
	}
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	if filePath == "" {
		fmt.Fprintln(os.Stderr, "Error: target chain file is required")
		os.Exit(1)
	}

	payload, err := resolvePayload(*dataStr, *fileStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading payload: %v\n", err)
		os.Exit(1)
	}
	if strings.TrimSpace(payload) == "" {
		if isInit {
			payload = "message: \"Genesis block initialized.\"\n"
		} else {
			fmt.Fprintln(os.Stderr, "Error: append requires non-empty payload via -d, -f, or stdin")
			os.Exit(1)
		}
	}

	customMeta, err := parseMetaFlags(metas)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing --meta: %v\n", err)
		os.Exit(1)
	}

	var meta map[string]any
	if isInit {
		meta, err = yamlchain.Init(filePath, payload, "", customMeta)
	} else {
		meta, err = yamlchain.Append(filePath, payload, customMeta)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	action := "Appended block"
	if isInit {
		action = "Initialized chain"
	}
	fmt.Printf("%s at %s (index=%v, meta_hash=%v)\n", action, filePath, meta["block_index"], meta["meta_hash"])
}

func runVerify(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: yamlchain verify <file>")
		os.Exit(1)
	}
	report, err := yamlchain.VerifyFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if !report.Valid {
		fmt.Fprintf(os.Stderr, "VERIFICATION FAILED: %s (component=%s)\n", report.Reason, report.TamperedComponent)
		os.Exit(1)
	}
	fmt.Printf("VERIFICATION PASSED: %s\n", args[0])
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Output JSON")
	filePath, restArgs := extractPositional(args)
	if err := fs.Parse(restArgs); err != nil {
		os.Exit(1)
	}
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	if filePath == "" {
		fmt.Fprintln(os.Stderr, "Usage: yamlchain status <file> [--json]")
		os.Exit(1)
	}

	st, err := yamlchain.Status(filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return
	}
	health := "Malformed"
	if st.IsHealthy {
		health = "Healthy"
	}
	fmt.Printf("File:        %s\n", filePath)
	fmt.Printf("File Health: %s\n", health)
	fmt.Printf("Block Count: %d\n", st.BlockCount)
	if st.LastBlock != nil {
		fmt.Printf("Last Block:  %v\n", st.LastBlock["block_index"])
		fmt.Printf("Last Time:   %v\n", st.LastBlock["timestamp"])
		fmt.Printf("Last Hash:   %v\n", st.LastBlock["meta_hash"])
	}
}

func runShow(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: yamlchain show <file> <block-index>")
		os.Exit(1)
	}
	idx, err := strconv.Atoi(args[1])
	if err != nil || idx < 0 {
		fmt.Fprintf(os.Stderr, "Invalid block index: %s\n", args[1])
		os.Exit(1)
	}
	blocks, err := yamlchain.ReadBlocks(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if idx >= len(blocks) {
		fmt.Fprintf(os.Stderr, "Block %d out of range (chain has %d blocks)\n", idx, len(blocks))
		os.Exit(1)
	}
	fmt.Println(strings.TrimSpace(blocks[idx].DataRaw))
}

func runRollover(args []string) {
	fs := flag.NewFlagSet("rollover", flag.ExitOnError)
	archivePath := fs.String("archive", "", "Archive destination path")
	filePath, restArgs := extractPositional(args)
	if err := fs.Parse(restArgs); err != nil {
		os.Exit(1)
	}
	if filePath == "" && fs.NArg() > 0 {
		filePath = fs.Arg(0)
	}
	if filePath == "" || *archivePath == "" {
		fmt.Fprintln(os.Stderr, "Usage: yamlchain rollover <file> --archive <archive-file>")
		os.Exit(1)
	}

	meta, err := yamlchain.Rollover(filePath, *archivePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Rollover failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Rolled over %s -> %s (new genesis hash=%v)\n", filePath, *archivePath, meta["meta_hash"])
}

func extractPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func resolvePayload(inline string, path string) (string, error) {
	if inline != "" {
		return inline, nil
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	stat, err := os.Stdin.Stat()
	if err == nil && (stat.Mode()&os.ModeCharDevice) == 0 {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return "", nil
}

func parseMetaFlags(items []string) (map[string]any, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("expected key=value, got %q", item)
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}
