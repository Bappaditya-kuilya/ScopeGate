# ScopeGate contributor helper targets.
# Thin wrappers over the existing local gates; no new tooling or dependencies.
# Run `make help` for usage.

.PHONY: help setup quick fmt clippy test test-default check cargo-audit cargo-deny dashboard bench bench-matrix fuzz validate

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

setup: ## Install Rust components and bench Python dependencies
	rustup component add rustfmt clippy
	python3 -m pip install -r bench/requirements.txt

quick: fmt clippy ## Fast checks: formatting + clippy

fmt: ## Check Rust formatting
	cargo fmt --all -- --check

clippy: ## Run clippy with warnings as errors
	cargo clippy --all-targets --all-features -- -D warnings

test: ## Run the full Rust test suite (all features)
	cargo test --all --all-features

test-default: ## Run the Rust test suite (default features, as in CI)
	cargo test --all

# Run the two cargo test suites sequentially (not as parallel prerequisites):
# a broker test uses a fixed temp-file path, so overlapping runs under
# `make -j check` could remove/overwrite each other's file.
check: fmt clippy cargo-audit cargo-deny ## Full Rust pre-beta gate
	$(MAKE) test-default
	$(MAKE) test

cargo-audit: ## Run cargo audit
	cargo audit

cargo-deny: ## Run cargo deny check
	cargo deny check advisories licenses bans sources

dashboard: ## Typecheck and build the dashboard (as in CI)
	cd dashboard && npm ci && npm run typecheck && npm run build

bench: ## Run the attack bench baseline
	python3 -m pytest bench -q

bench-matrix: ## Run the managed bench matrix
	./bench/ci_artifacts.sh matrix

fuzz: ## Run parser fuzz smoke targets
	bash scripts/fuzz_smoke.sh

validate: check dashboard bench ## Rust gate + dashboard typecheck/build + baseline attack bench (not matrix/fuzz/SDK/e2e)
