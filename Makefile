# whatweb-rs: identify the technologies a website runs, like WhatWeb.
# Run `make` (or `make help`) to list targets.

CARGO ?= cargo
PREFIX ?= $(HOME)/.local
NAME := whatweb-rs
# Set TARGET (e.g. x86_64-unknown-linux-musl) to build and package a static
# binary for that target instead of the host one.
TARGET ?=
TARGET_DIR ?= $(or $(CARGO_TARGET_DIR),target)
ASSETS := target/dist

ifeq ($(TARGET),)
BIN := $(TARGET_DIR)/release/$(NAME)
TARGET_FLAG :=
else
BIN := $(TARGET_DIR)/$(TARGET)/release/$(NAME)
TARGET_FLAG := --target $(TARGET)
endif

.DEFAULT_GOAL := help
.PHONY: help build install assets test e2e cov fmt fmt-check lint check compare deb rpm clean

help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build the release binary (honours TARGET)
	$(CARGO) build --release --locked $(TARGET_FLAG)

install: ## Install whatweb-rs into PREFIX/bin
	$(CARGO) install --path . --locked --root $(PREFIX)

assets: build ## Generate the man page and shell completions
	mkdir -p $(ASSETS)
	$(BIN) --man > $(ASSETS)/$(NAME).1
	$(BIN) --completions bash > $(ASSETS)/$(NAME).bash
	$(BIN) --completions zsh > $(ASSETS)/_$(NAME)
	$(BIN) --completions fish > $(ASSETS)/$(NAME).fish

test: ## Run the unit, rule and e2e tests
	$(CARGO) test --locked

e2e: ## Run the e2e tests against the loopback fixture servers
	$(CARGO) test --locked --test e2e

cov: ## Show line coverage (needs cargo-llvm-cov)
	$(CARGO) llvm-cov --locked --summary-only

fmt: ## Format the code
	$(CARGO) fmt --all

fmt-check: ## Check formatting
	$(CARGO) fmt --all -- --check

lint: ## Run clippy with warnings as errors
	$(CARGO) clippy --all-targets --locked -- -D warnings

check: fmt-check lint test ## Run everything CI runs

compare: ## Compare detected technologies with WhatWeb on the fixtures
	$(CARGO) build --release --locked --bins --examples
	RS_BIN=$(TARGET_DIR)/release/$(NAME) FIXTURE_BIN=$(TARGET_DIR)/release/examples/fixtured bash scripts/compare.sh

deb: assets ## Build a .deb (honours TARGET)
	$(CARGO) deb --no-build --locked $(TARGET_FLAG)

rpm: assets ## Build an .rpm (honours TARGET)
	$(CARGO) generate-rpm $(TARGET_FLAG)

clean: ## Remove build output
	$(CARGO) clean
	rm -rf dist
