PATH := /home/aaron/.local/bin:/home/aaron/.local/go/bin:$(PATH)
IMAGE := keyturn-web:local

.PHONY: help check build test e2e serve run-server docker-build docker-run nodesim-up nodesim-down deploy-gcp

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

check: ## Run Go vet and race-enabled unit tests
	go vet ./...
	go test -race ./...

build: ## Build yamlchain CLI, keyturn-server, and keyturn-nodesim binaries
	go build -o bin/yamlchain ./cmd/yamlchain
	go build -o bin/keyturn-server ./cmd/server
	go build -o bin/keyturn-nodesim ./cmd/nodesim

test: ## Run verbose race-enabled unit tests
	go test -race -v ./...

e2e: ## Run full-stack HTTP + SSE + MQTT-over-WS E2E tests
	go test -race -v -run E2E ./cmd/server ./internal/twoperson

serve: run-server ## Start local switchboard dev server (HTTP :8080, MQTT :1883)

run-server: ## Run switchboard locally via go run
	MQTT_TCP_ADDR=:1883 go run ./cmd/server

docker-build: ## Build container image
	docker build -t $(IMAGE) .

docker-run: ## Run container locally
	docker run --rm -p 8080:8080 -p 1883:1883 -e MQTT_TCP_ADDR=:1883 $(IMAGE)

nodesim-up: ## Build and start the Keyturn Node Simulator Docker container (:8090)
	docker compose -f docker-compose.nodesim.yml up -d --build

nodesim-down: ## Stop the Keyturn Node Simulator Docker container
	docker compose -f docker-compose.nodesim.yml down

deploy-gcp: ## Deploy switchboard to Cloud Run (adwb-4444)
	gcloud run deploy keyturn \
		--source . \
		--project=adwb-4444 \
		--region=us-west1 \
		--max-instances=1 \
		--allow-unauthenticated
