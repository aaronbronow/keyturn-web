#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.local/go/bin:$PATH"
export PORT="${PORT:-8080}"
export MQTT_TCP_ADDR="${MQTT_TCP_ADDR:-:1883}"
export CHAIN_PATH="${CHAIN_PATH:-./data/chain.yaml}"

go build -o ./bin/keyturn-server ./cmd/server
exec ./bin/keyturn-server
