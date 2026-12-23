# keyturn

A two-person-rule rotating phone-number & QR telepresence switchboard backed by a general-purpose Go `yaml-chain` (`1.0.0`) cryptographic multi-document YAML log.

## Quick Start (CLI)

```bash
make test
make build

./bin/yamlchain init /tmp/demo.yaml -d $'author: Aaron\ntopic: VAULT-7'
./bin/yamlchain append /tmp/demo.yaml -d $'event: dial_in\nterminal: term-1' --meta terminal_id=term-1
./bin/yamlchain verify /tmp/demo.yaml
./bin/yamlchain status /tmp/demo.yaml
```

## 4-Booth Switchboard Demo Server

```bash
# Run locally (HTTP :8080, MQTT-over-WS /mqtt, raw MQTT TCP :1883)
make run-server
```

Open:
- `http://localhost:8080/sim` — 4 virtual booths (`term-1`..`term-4`) speaking MQTT-over-WS (`/mqtt`), Lobby QR, Reveal Trick panel, and live `chain.yaml`
- `http://localhost:8080/booth/term-1` — Zero-hardware Webcam QR Booth + WebRTC video portal (`term-1`..`term-4`)
- `http://localhost:8080/` — Guest Phone UI: create a carried lock, view your rotating QR + `(XXX) XXX-XXXX` number, and share the partner invite QR (`/join/<token>`)
- `http://localhost:8080/qr.png` — Scannable Lobby QR code

### MQTT Topics
- **Booth -> Server:** `yc/term/<terminal_id>/input` (`{"code":"4178308192","ts":1766280000,"sig":"<hmac-sha256>"}` or `code: "HANGUP"`)
- **Server -> Booth:** `yc/term/<terminal_id>/display` (`{"text":"CnnCt","led":"green","blink":true,"room_id":"room_...","peer_terminal":"term-3","phase":"CONNECTED","message":"..."}`)
- **Booth <-> Booth (WebRTC signaling):** `yc/rtc/<room_id>/<terminal_id>` (`offer`, `answer`, `ice`, `ready`)

## Docker & Cloud Run (`adwb-4444`)

```bash
make docker-build
make docker-run

# Deploy to Cloud Run (single :8080 port with MQTT-over-WSS at wss://<url>/mqtt)
make deploy-gcp
```
