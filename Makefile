BIN := build/trailglass

.PHONY: build test race cover fuzz bench demo lint verify clean

build:
	CGO_ENABLED=0 go build -trimpath -o $(BIN) ./cmd/trailglass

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

bench: build
	$(BIN) bench --profile core --sessions 300000 --seed 42
	$(BIN) bench --profile core --sessions 300000 --seed 1337
	$(BIN) bench --profile end_to_end --sessions 30000 --seed 42
	$(BIN) bench --profile saturation --sessions 20000 --seed 42

demo: build
	$(BIN) demo --seed 42

lint:
	@go mod edit -json | grep -Eq '"Require": (null|\[\])' || { echo "go.mod must have zero requirements"; exit 1; }
	@files=$$(gofmt -l .) && { test -z "$$files" || { echo "$$files"; exit 1; }; }
	go vet ./...

verify: lint test race cover fuzz build
	$(BIN) demo --seed 42 --no-serve
	$(BIN) bench --profile core --sessions 30000 --seed 42

clean:
	rm -f $(BIN)
