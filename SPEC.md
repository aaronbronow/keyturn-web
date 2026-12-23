# yaml-chain Wire Format Specification (`1.0.0`)

`yaml-chain` stores a tamper-evident, append-only hash chain as a single multi-document YAML file. Every block consists of **two consecutive YAML documents**:

```yaml
<arbitrary YAML payload document>
---
$yaml-chain-meta:
  version: 1.0.0
  block_index: 0
  timestamp: 2026-12-20T18:59:58.123Z
  hashing_strategy: raw
  data_hash: <sha256-hex>
  prev_meta_hash: "0000000000000000000000000000000000000000000000000000000000000000"
  meta_hash: <sha256-hex>
```

---

## 1. Document Framing (`hashing_strategy: raw`)

1. Normalize `\r\n` line endings to `\n`.
2. Split documents on lines matching `/^---\s*$/`.
3. Every block `i` (`0, 1, 2, ...`) is a `[dataDoc, metaDoc]` pair (`2*i`, `2*i+1`). An odd number of documents or an empty file is invalid (`tamperedComponent: structure`).
4. `data_hash` is the lowercase hex SHA-256 of `trim(dataDoc)` (UTF-8, leading/trailing whitespace stripped). Comments and formatting inside `dataDoc` are preserved and covered by `data_hash`.

---

## 2. Metadata Canonicalization (`meta_hash`)

1. Parse `metaDoc` and extract the `$yaml-chain-meta` mapping.
2. Preserve `timestamp` as a **raw string scalar** (do not re-format via `time.Time`, which can alter fractional seconds).
3. Copy all fields of `$yaml-chain-meta` **except** `meta_hash`. Arbitrary custom fields (e.g., `terminal_id`, `terminal_sig`, `committer`, `signature`) are permitted and included in the hash.
4. Recursively sort all object keys alphabetically, serialize as compact JSON **without HTML escaping** (`<`, `>`, `&` preserved literally), and compute lowercase hex SHA-256.

---

## 3. Chain Linkage & Genesis Rollover

- `block_index` must equal `i` (`0, 1, 2, ...`).
- For `i > 0`, `prev_meta_hash` must equal `meta_hash` of block `i - 1`.
- For `i == 0`:
  - Normally `prev_meta_hash` equals 64 zeros (`0000...0000`).
  - If block `0` payload contains a truthy `genesis_rollover` key (at top level or nested one level deep), `prev_meta_hash` must be a valid 64-character hex SHA-256 hash bridging to the terminal `meta_hash` of the archived chain.

---

## 4. Cloud Run Deployment Notes (`adwb-4444` / `us-west1`)

- **Single HTTP Port (`:8080`)**: Cloud Run exposes HTTP/WebSocket on `:8080` (no raw TCP `:1883`). Phase 2 will serve the Mobile QR Web UI (`/`), SSE live events (`/api/events`), REST endpoints (`/api/*`), and MQTT-over-WebSocket (`/mqtt`) on `:8080` (with optional raw TCP `:1883` when running locally in Docker).
- **Single-Writer Concurrency**: Deploy with `--max-instances=1` so the in-process `yamlchain.Store` mutex serializes all appends to `chain.yaml` without split-brain writes.
- **Persistence**: Local/ephemeral `/tmp/chain.yaml` works out of the box for demos; mount a Cloud Storage FUSE volume if persistence across container restarts is needed.
