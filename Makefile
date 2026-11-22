SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

GO ?= go
GOLANGCI_LINT ?= $(shell \
	if command -v golangci-lint >/dev/null 2>&1 && golangci-lint --version 2>&1 | grep -q 'version 2\.'; then \
		command -v golangci-lint; \
	elif [[ -x /usr/local/bin/golangci-lint ]] && /usr/local/bin/golangci-lint --version 2>&1 | grep -q 'version 2\.'; then \
		echo /usr/local/bin/golangci-lint; \
	elif [[ -x /opt/homebrew/bin/golangci-lint ]] && /opt/homebrew/bin/golangci-lint --version 2>&1 | grep -q 'version 2\.'; then \
		echo /opt/homebrew/bin/golangci-lint; \
	else \
		echo golangci-lint; \
	fi)

BGPQ3_BIN ?= $(CURDIR)/.cache/bin/bgpq3
FUZZTIME ?= 10s

.PHONY: help build test race cover test-integration test-live test-diff test-e2e \
        bench fuzz lint vet vuln deadcode shellcheck doc build-c-bgpq3 clean

help: ## Show available make targets
	@awk 'BEGIN {FS = ":.*##"; printf "Usage:\n  make <target>\n\nTargets:\n"} \
		/^[a-zA-Z0-9_-]+:.*?##/ { printf "  %-18s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build all Go packages and binaries
	$(GO) build ./...

test: ## Run unit tests
	$(GO) test ./...

race: ## Run unit tests with race detector (-count=3)
	$(GO) test -race -count=3 ./...

cover: ## Run tests with race detector and generate coverage.out
	$(GO) test -race -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

test-integration: ## Run hermetic integration tests (//go:build integration)
	$(GO) test -tags=integration -race ./...

test-live: ## Run live IRRd smoke tests (//go:build live_irrd)
	$(GO) test -tags=live_irrd -v ./...

build-c-bgpq3: ## Build reference C bgpq3 binary for differential oracle tests
	./scripts/build-c-bgpq3.sh "$(BGPQ3_BIN)"

test-diff: build-c-bgpq3 ## Run differential C-oracle tests against reference C bgpq3
	@if [[ -d internal/oracle ]]; then \
		BGPQ3_BIN="$(BGPQ3_BIN)" $(GO) test -race -v ./internal/oracle/...; \
	else \
		echo "internal/oracle not yet implemented; verified reference C bgpq3 build."; \
	fi

test-e2e: ## Run full-stack Docker Compose E2E suite
	@if [[ -x scripts/e2e-stack.sh ]]; then \
		./scripts/e2e-stack.sh; \
	else \
		echo "scripts/e2e-stack.sh not yet implemented."; \
	fi

bench: ## Run Go benchmarks with memory allocation stats
	$(GO) test -bench=. -benchmem -run=^$$ ./...

fuzz: ## Run smoke fuzzing (FUZZTIME=10s) across all Fuzz* targets
	@set -euo pipefail; \
	pkgs=$$($(GO) list ./...); \
	for pkg in $$pkgs; do \
		targets=$$($(GO) test -list='^Fuzz' "$$pkg" | grep '^Fuzz' || true); \
		for target in $$targets; do \
			echo "Fuzzing $$pkg :: $$target ($$FUZZTIME)"; \
			$(GO) test -run=^$$ -fuzz="^$${target}$$" -fuzztime="$(FUZZTIME)" "$$pkg"; \
		done; \
	done

lint: ## Run golangci-lint v2 across all build tags
	$(GOLANGCI_LINT) run --build-tags=integration,live_irrd ./...

vet: ## Run go vet across all packages
	$(GO) vet ./...

vuln: ## Run govulncheck vulnerability scan
	govulncheck ./...

deadcode: ## Check for unreachable functions across binaries
	deadcode ./...

shellcheck: ## Lint all shell scripts with shellcheck
	shellcheck scripts/*.sh

doc: ## Verify go doc renders cleanly across all packages
	@set -euo pipefail; \
	for pkg in $$($(GO) list ./...); do \
		$(GO) doc -all "$$pkg" >/dev/null; \
	done

clean: ## Remove build artifacts and coverage files
	rm -rf bin dist .cache coverage.out coverage.html *.prof
