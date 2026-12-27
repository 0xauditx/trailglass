BIN := build/trailglass
VERSION ?= $(shell git describe --tags --match 'v[0-9]*' 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --verify HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

.PHONY: build test race cover fuzz bench demo demo-live eval lint verify clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)" -o $(BIN) ./cmd/trailglass

test:
	go test ./...

race:
	go test -race ./...

cover:
	go test -cover ./...

fuzz:
	go test -fuzz=FuzzParseEvent -fuzztime=3s ./internal/event
	go test -fuzz=FuzzParseNginxLog -fuzztime=3s ./internal/ingest
	go test -fuzz=FuzzParseEnvoyLog -fuzztime=3s ./internal/ingest
	go test -fuzz=FuzzJA4 -fuzztime=2s ./internal/fingerprint
	go test -fuzz=FuzzParseJA4 -fuzztime=2s ./internal/fingerprint
	go test -fuzz=FuzzVerifyPoW -fuzztime=2s ./internal/enforce
	go test -fuzz=FuzzParseNginxCombined -fuzztime=2s ./internal/ingest
	go test -fuzz=FuzzParseAWSALB -fuzztime=2s ./internal/ingest
	go test -fuzz=FuzzParseCloudflareJSON -fuzztime=2s ./internal/ingest

bench: build
	go test -run=TestDecideLatency -v -bench=BenchmarkShieldDecide ./internal/integration
	go test -run=^$$ -bench=BenchmarkVerifyPoW ./internal/enforce
	$(BIN) bench --profile core --sessions 300000 --seed 42
	$(BIN) bench --profile core --sessions 300000 --seed 1337
	$(BIN) bench --profile end_to_end --sessions 30000 --seed 42
	$(BIN) bench --profile saturation --sessions 20000 --seed 42

demo-live: build
	$(BIN) demo --live

demo: build
	$(BIN) demo --seed 42

eval: build
	$(BIN) eval

lint:
	@go mod edit -json | grep -Eq '"Require": (null|\[\])' || { echo "go.mod must have zero requirements"; exit 1; }
	@files=$$(gofmt -l .) && { test -z "$$files" || { echo "$$files"; exit 1; }; }
	go vet ./...

verify: lint test race cover fuzz build
	$(BIN) rules list
	$(BIN) demo --seed 42 --no-serve
	$(BIN) demo --live --no-serve
	$(BIN) eval
	$(BIN) eval --compare
	$(BIN) bench --profile core --sessions 30000 --seed 42

clean:
	rm -f $(BIN)
