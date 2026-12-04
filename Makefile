VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMPOSE := docker compose -f deploy/compose/compose.yaml
BENCH   := docker compose -f deploy/compose/bench.yaml --profile load

.PHONY: build test e2e fuzz check up down bench

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/davidocoutoinacio-hash/LBaas/internal/cli.Version=$(VERSION)" -o bin/ ./cmd/...

test:
	go test -race -count=1 ./...

e2e: ## needs Docker
	go test -tags e2e -count=1 -v -timeout 15m ./test/e2e/

fuzz:
	go test -run '^$$' -fuzz FuzzParse -fuzztime 60s ./internal/model/
	go test -run '^$$' -fuzz FuzzHandle -fuzztime 60s ./internal/dns/

check:
	test -z "$$(gofmt -l cmd internal test)"
	go vet -tags e2e ./...
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

bench:
	$(BENCH) up -d --build lb app1 app2
	sleep 10
	$(BENCH) run --rm load
	$(BENCH) down -v
