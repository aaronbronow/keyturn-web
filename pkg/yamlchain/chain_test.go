package yamlchain

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestInitAppendVerifyStatusAndTail(t *testing.T) {
	dir := t.TempDir()
	chainPath := filepath.Join(dir, "chain.yaml")

	meta0, err := Init(chainPath, "author: Aaron\nrole: Initiator", "", nil)
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if idx, ok := asInt(meta0["block_index"]); !ok || idx != 0 {
		t.Fatalf("expected block_index 0, got %v", meta0["block_index"])
	}

	meta1, err := Append(chainPath, "author: Bob\nrole: Receiver", nil)
	if err != nil {
		t.Fatalf("Append 1 failed: %v", err)
	}
	if meta1["prev_meta_hash"] != meta0["meta_hash"] {
		t.Fatalf("expected prev_meta_hash %v, got %v", meta0["meta_hash"], meta1["prev_meta_hash"])
	}

	if _, err := Append(chainPath, "author: Carol\nrole: Observer", nil); err != nil {
		t.Fatalf("Append 2 failed: %v", err)
	}

	report, err := VerifyFile(chainPath)
	if err != nil {
		t.Fatalf("VerifyFile error: %v", err)
	}
	if !report.Valid {
		t.Fatalf("expected valid chain, got invalid: %s", report.Reason)
	}

	status, err := Status(chainPath)
	if err != nil {
		t.Fatalf("Status error: %v", err)
	}
	if status.BlockCount != 3 || !status.IsHealthy {
		t.Fatalf("unexpected status: %+v", status)
	}

	tail, err := ReadTail(chainPath, 2)
	if err != nil {
		t.Fatalf("ReadTail error: %v", err)
	}
	if len(tail) != 2 || tail[0].Index != 1 || tail[1].Index != 2 {
		t.Fatalf("unexpected tail: %+v", tail)
	}
}

func TestTamperDetection(t *testing.T) {
	cases := []struct {
		name              string
		mutate            func(content string) string
		expectedComponent string
		expectedBlock     int
	}{
		{
			name: "data tamper",
			mutate: func(c string) string {
				return strings.Replace(c, "author: Aaron", "author: Eve", 1)
			},
			expectedComponent: "data",
			expectedBlock:     0,
		},
		{
			name: "meta hash tamper",
			mutate: func(c string) string {
				return strings.Replace(c, "  meta_hash: ", "  meta_hash: 1111", 1)
			},
			expectedComponent: "meta",
			expectedBlock:     0,
		},
		{
			name: "broken chain link",
			mutate: func(c string) string {
				// Replace second block's prev_meta_hash (the one not all zeros).
				lines := strings.Split(c, "\n")
				for i, l := range lines {
					if strings.Contains(l, "prev_meta_hash:") && !strings.Contains(l, GenesisPrevHash) {
						lines[i] = "  prev_meta_hash: ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
						break
					}
				}
				return strings.Join(lines, "\n")
			},
			expectedComponent: "chain",
			expectedBlock:     1,
		},
		{
			name: "index mismatch",
			mutate: func(c string) string {
				return strings.Replace(c, "block_index: 1", "block_index: 99", 1)
			},
			expectedComponent: "index",
			expectedBlock:     1,
		},
		{
			name: "odd document count",
			mutate: func(c string) string {
				return c + "---\ndangling: true\n"
			},
			expectedComponent: "structure",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "chain.yaml")
			if _, err := Init(p, "author: Aaron", "", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := Append(p, "author: Bob", nil); err != nil {
				t.Fatal(err)
			}

			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(tc.mutate(string(raw))), 0o644); err != nil {
				t.Fatal(err)
			}

			report, err := VerifyFile(p)
			if err != nil {
				t.Fatalf("VerifyFile error: %v", err)
			}
			if report.Valid {
				t.Fatalf("expected tamper detection for %s, but passed", tc.name)
			}
			if report.TamperedComponent != tc.expectedComponent {
				t.Fatalf("expected component %q, got %q (reason: %s)", tc.expectedComponent, report.TamperedComponent, report.Reason)
			}
			if tc.expectedComponent != "structure" && report.BlockIndex != tc.expectedBlock {
				t.Fatalf("expected block %d, got %d", tc.expectedBlock, report.BlockIndex)
			}
		})
	}

	t.Run("empty file", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "empty.yaml")
		if err := os.WriteFile(p, []byte("   \n"), 0o644); err != nil {
			t.Fatal(err)
		}
		report, err := VerifyFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if report.Valid || report.TamperedComponent != "structure" {
			t.Fatalf("expected invalid structure report, got %+v", report)
		}
	})
}

func TestCustomMetaAndHTMLChars(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "custom.yaml")

	custom := map[string]any{
		"terminal_id":  "term-A",
		"terminal_sig": "sig<abc&123>",
		"nested": map[string]any{
			"z_key": 2,
			"a_key": "x>y",
		},
	}
	if _, err := Init(p, "event: unlock_request\ntopic: VAULT-7", "", custom); err != nil {
		t.Fatalf("Init with customMeta failed: %v", err)
	}
	if _, err := Append(p, "event: key_turn\nterminal: term-A", map[string]any{"terminal_id": "term-A"}); err != nil {
		t.Fatalf("Append with customMeta failed: %v", err)
	}

	report, err := VerifyFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Valid {
		t.Fatalf("expected valid customMeta chain, got: %s", report.Reason)
	}
}

func TestRolloverStandaloneIsolation(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "chain.yaml")
	archive := filepath.Join(dir, "chain-archive.yaml")

	if _, err := Init(active, "step: 0", "", nil); err != nil {
		t.Fatal(err)
	}
	last, err := Append(active, "step: 1", nil)
	if err != nil {
		t.Fatal(err)
	}

	newGenesis, err := Rollover(active, archive)
	if err != nil {
		t.Fatalf("Rollover failed: %v", err)
	}
	if newGenesis["prev_meta_hash"] != last["meta_hash"] {
		t.Fatalf("rollover prev_meta_hash mismatch: got %v, want %v", newGenesis["prev_meta_hash"], last["meta_hash"])
	}

	if report, err := VerifyFile(archive); err != nil || !report.Valid {
		t.Fatalf("archived chain failed verification: err=%v report=%+v", err, report)
	}

	// Delete archive to prove standalone verification of active rolled-over chain.
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	if report, err := VerifyFile(active); err != nil || !report.Valid {
		t.Fatalf("active rolled-over chain failed standalone verification: err=%v report=%+v", err, report)
	}
}

func TestConcurrentStoreAppends(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "concurrent.yaml")
	store := NewStore(p)

	if _, err := store.Init("event: genesis", "", nil); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if _, err := store.Append(fmt.Sprintf("worker: %d", n), nil); err != nil {
				t.Errorf("concurrent append %d failed: %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	report, err := store.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if !report.Valid {
		t.Fatalf("concurrent chain failed verification: %s", report.Reason)
	}
	status, err := store.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.BlockCount != 11 {
		t.Fatalf("expected 11 blocks, got %d", status.BlockCount)
	}
}

func TestGoldenFixtures(t *testing.T) {
	fixtures := []string{
		filepath.Join("testdata", "legacy-example.yaml"),
		filepath.Join("testdata", "packablock-example.yaml"),
	}
	for _, f := range fixtures {
		t.Run(f, func(t *testing.T) {
			report, err := VerifyFile(f)
			if err != nil {
				t.Fatalf("VerifyFile(%s) error: %v", f, err)
			}
			if !report.Valid {
				t.Fatalf("golden fixture %s failed verification: %s", f, report.Reason)
			}
		})
	}
}

func TestPackablockClientInterop(t *testing.T) {
	bunPath, err := exec.LookPath("bun")
	if err != nil {
		t.Skip("bun not installed; skipping live packablock-client interop check")
	}
	pkablkEntry := "/home/aaron/dev/packablock/packablock-client/index.ts"
	if _, err := os.Stat(pkablkEntry); err != nil {
		t.Skip("packablock-client not present locally; skipping live interop check")
	}

	dir := t.TempDir()
	chainPath := filepath.Join(dir, "interop.yaml")
	archivePath := filepath.Join(dir, "interop-archive.yaml")

	custom := map[string]any{
		"terminal_id":  "term-A",
		"terminal_sig": "hmac<a&b>",
	}
	if _, err := Init(chainPath, "event: unlock_request\ntopic: VAULT-7", "", custom); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(chainPath, "event: key_turn\nterminal_id: term-A", map[string]any{"terminal_id": "term-A"}); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bunPath, "run", pkablkEntry, "check", chainPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("packablock-client check failed on Go-generated chain: %v\n%s", err, string(out))
	}

	// Also verify a Go-generated rollover chain with packablock-client.
	if _, err := Rollover(chainPath, archivePath); err != nil {
		t.Fatal(err)
	}
	cmdRollover := exec.Command(bunPath, "run", pkablkEntry, "check", chainPath)
	outRollover, err := cmdRollover.CombinedOutput()
	if err != nil {
		t.Fatalf("packablock-client check failed on Go-generated rollover chain: %v\n%s", err, string(outRollover))
	}
}
