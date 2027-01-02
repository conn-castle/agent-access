# Canonical command entry point for local development and CI.
# Keep all toolchain caches in their shared per-user locations (never inside
# this checkout).

GOBIN := $(shell go env GOPATH)/bin
PROTO_PATH := $(GOBIN):$(PATH)
PROTO_FILES := protocol/agentaccess.proto
GO_DIRS := cli e2e internal protocol relay
GO_PKGS := ./cli/... ./e2e/... ./internal/... ./protocol/... ./relay/...

.PHONY: help check check-apple check-apple-headless screenshots check-e2e check-infra check-web fmt lint proto proto-check test build-cli build-relay build-lambda package-lambda run-relay clean

help:
	@echo "Targets:"
	@echo "  make check        Run formatting, linting, proto drift check, and tests"
	@echo "  make check-apple-headless  Run static and package checks, compile app tests without launching them"
	@echo "  make check-apple  Run the Apple checks including app tests (opens windows and runs Simulator)"
	@echo "  make screenshots  Capture visible Debug fixtures (PLATFORM, SCENE, APPEARANCE)"
	@echo "  make check-e2e    Run cross-stack E2E tests (Swift client <-> real Go relay <-> real CLI)"
	@echo "  make check-infra  Run CDK TypeScript tests and synth verification"
	@echo "  make check-release         Check delivery workflow, scripts and policy"
	@echo "  make check-compatibility   Exercise released binaries and current code over loopback"
	@echo "  make check-web    Run static website and Cloudflare Pages Function tests"
	@echo "  make fmt          Format Go source files"
	@echo "  make lint         Run formatting check, go vet, and proto drift check"
	@echo "  make proto        Regenerate Go and Swift types from protocol/"
	@echo "  make proto-check  Verify generated Go and Swift protobuf files are up to date"
	@echo "  make test         Run unit and integration tests (uncached)"
	@echo "  make build-cli    Build local agent-access CLI binary"
	@echo "  make build-relay  Build local relay server binary"
	@echo "  make build-lambda Build ARM64 Linux AWS Lambda bootstrap binary"
	@echo "  make package-lambda Build deterministic ARM64 Lambda zip and print pin metadata"
	@echo "  make run-relay    Run local relay server for development (--dev-auth)"
	@echo "  make clean        Remove local build artifacts"

check: lint test

check-apple-headless:
	APPLE_PLATFORM=headless ./apple/scripts/check_apple.sh

check-apple:
	./apple/scripts/check_apple.sh

screenshots:
	python3 -B apple/scripts/screenshots.py

check-e2e:
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	go build -o "$$tmp/agent-access" ./cli/cmd/agent-access && \
	go build -o "$$tmp/agent-access-relay" ./relay/cmd/agent-access-relay && \
	AGENT_ACCESS_E2E_CLI="$$tmp/agent-access" AGENT_ACCESS_E2E_RELAY="$$tmp/agent-access-relay" \
	swift test --package-path apple/Packages/AgentAccessCore \
		--scratch-path "$$HOME/Library/Caches/agent-access-swift-core" \
		--filter AgentAccessCrossStackTests

check-infra:
	cd infra && npm run build && npm test && \
		CDK_DEFAULT_ACCOUNT=000000000000 CDK_DEFAULT_REGION=us-east-1 \
		RELAY_BOOTSTRAP_BUCKETS_ONLY=1 npx cdk synth --quiet >/dev/null && \
		CDK_DEFAULT_ACCOUNT=000000000000 CDK_DEFAULT_REGION=us-east-1 \
		RELAY_ARTIFACT_KEY=releases/$$(printf '%040d' 0).zip \
		RELAY_ARTIFACT_SHA256=$$(printf '%064d' 0) \
		RELEASE_REVISION=$$(printf '%040d' 0) \
		MIN_CLI_VERSION=0.2.0 npx cdk synth --quiet >/dev/null

check-web:
	cd web && npm test

fmt:
	gofmt -w $(GO_DIRS)

lint: proto-check
	@unformatted=$$(gofmt -l $(GO_DIRS)); \
	if [ -n "$$unformatted" ]; then echo "Unformatted files:"; echo "$$unformatted"; exit 1; fi
	go vet $(GO_PKGS)

proto:
	mkdir -p protocol/gen/go protocol/gen/swift
	PATH="$(PROTO_PATH)" protoc \
		-I protocol \
		--go_out=protocol/gen/go \
		--go_opt=module=github.com/conn-castle/agent-access/protocol/gen/go \
		--swift_out=protocol/gen/swift \
		--swift_opt=Visibility=Public \
		$(PROTO_FILES)

proto-check:
	@tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	mkdir -p "$$tmpdir/go" "$$tmpdir/swift"; \
	PATH="$(PROTO_PATH)" protoc \
		-I protocol \
		--go_out="$$tmpdir/go" \
		--go_opt=module=github.com/conn-castle/agent-access/protocol/gen/go \
		--swift_out="$$tmpdir/swift" \
		--swift_opt=Visibility=Public \
		$(PROTO_FILES); \
	diff -ru protocol/gen/go "$$tmpdir/go" && diff -ru protocol/gen/swift "$$tmpdir/swift"

test:
	go test -count=1 -race $(GO_PKGS)

build-cli:
	mkdir -p bin
	go build -o bin/agent-access ./cli/cmd/agent-access

build-relay:
	mkdir -p bin
	go build -o bin/agent-access-relay ./relay/cmd/agent-access-relay

build-lambda:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags lambda.norpc -o bin/bootstrap ./relay/cmd/agent-access-lambda

package-lambda:
	./delivery/package-lambda.sh HEAD bin/relay-lambda.zip

run-relay:
	go run ./relay/cmd/agent-access-relay --dev-auth

clean:
	rm -rf bin/ dist/

.PHONY: check-release check-compatibility
check-release:
	actionlint
	shellcheck delivery/*.sh
	python3 -B -m unittest discover -s delivery

check-compatibility:
	./delivery/compatibility.sh

.PHONY: verify-release
verify-release:
	./delivery/verify.sh
