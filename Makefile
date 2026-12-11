# Canonical command entry point for local development and CI.
# Keep all toolchain caches in their shared per-user locations (never inside
# this checkout).

.PHONY: help check fmt lint test proto build-cli build-relay run-relay clean

help:
	@echo "Targets:"
	@echo "  make check        Run formatting, linting, and tests"
	@echo "  make fmt          Format Go source files"
	@echo "  make lint         Run linters"
	@echo "  make test         Run unit and integration tests (uncached)"
	@echo "  make proto        Regenerate Go and Swift types from protocol/"
	@echo "  make build-cli    Build local agent-access CLI binary"
	@echo "  make build-relay  Build local relay server binary"
	@echo "  make run-relay    Run local relay server for development"
	@echo "  make clean        Remove local build artifacts"

check: lint test

fmt:
	@if [ -f go.mod ]; then gofmt -w .; else echo "No Go module yet (Phase 1)"; fi

lint:
	@if [ -f go.mod ]; then \
		unformatted=$$(gofmt -l .); \
		if [ -n "$$unformatted" ]; then echo "Unformatted files:"; echo "$$unformatted"; exit 1; fi; \
		go vet ./...; \
	else echo "No Go module yet (Phase 1)"; fi

test:
	@if [ -f go.mod ]; then go test -count=1 ./...; else echo "No Go module yet (Phase 1)"; fi

proto:
	@echo "Protobuf generation wired in Phase 1 (protocol/)"

build-cli:
	@echo "CLI build wired in Phase 1 (cli/)"

build-relay:
	@echo "Relay build wired in Phase 1 (relay/)"

run-relay:
	@echo "Local relay runner wired in Phase 1 (relay/)"

clean:
	rm -rf bin/ dist/
