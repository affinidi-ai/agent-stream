# ==============================================================================
# Agent Stream - Makefile
# ==============================================================================
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
#
# This Makefile provides convenient shortcuts for common development tasks.
# Run `make help` for a list of available commands.
#
# Prerequisites:
# - Rust 1.95.0+ with cargo
# - Node.js and npm (for frontend)
# - Docker (for containerized deployment)
# - jq (for some storage operations)
# ==============================================================================

.PHONY: help cargo-release cargo-build run-debug run-watch run-release \
        config-certs config-debug config-debug-dev config-debug-x config-test config-release install-deps install-rust-deps install-python-deps verify-rust-deps verify-xml-libs fix-xml-libs install-git-hooks \
        docker-build-local docker-build-local-dev docker-rebuild-local docker-rebuild-local-dev docker-run docker-run-dev docker-shell docker-network \
        config-docker \
	test test-unit test-bins test-module test-integration test-policies test-coverage test-junit test-rust-ci test-bdd npm-test npm-test-ci npm-build npm-build-ci npm-install npm-install-ci clippy clippy-ci fmt fmt-www-all fmt-check lint lint-bdd-gherkin lint-changelog shellcheck npm-lint npm-lint-www-all npm-lint-ci check cargo-build-ci node-ci rust-ci ci-happy ci-happy-full ci-happy-quick ci-fmt ci-clippy ci-audit ci-deny ci-frontend ci-frontend-lint ci-local-tooling ci-docs ci-gherkin ci-changelog ci-toolchain ci-test ci-coverage ci-surface-bdd node-local rust-local local audit-www-all audit-fix-www-all license-check \
        www www-dev \
        clean clean-all clean-stale clear-storage clear-storage-local \
        setup-dynamodb \
        generate-cert trust-cert mediator mediator-up mediator-down \
        ngrok pre-commit pre-commit-rust pre-commit-rust-test pre-commit-node dev full-setup release \
        ui-test ui-test-headed ui-test-report \
        testkit-smoke testkit testkit-full testkit-load \
        confidence-fast confidence-full make-client

# Default target
.DEFAULT_GOAL := help

# Colors for terminal output
BLUE := $(shell printf '\033[0;34m')
GREEN := $(shell printf '\033[0;32m')
YELLOW := $(shell printf '\033[1;33m')
RED := $(shell printf '\033[0;31m')
NC := $(shell printf '\033[0m')

RUST_LLVM_MAJOR := $(shell rustc -vV 2>/dev/null | sed -n 's/^LLVM version: \([0-9][0-9]*\).*/\1/p')
RUST_LLVM_PREFIX := $(firstword $(wildcard /opt/homebrew/opt/llvm@$(RUST_LLVM_MAJOR) /usr/local/opt/llvm@$(RUST_LLVM_MAJOR)))
RUST_LLVM_DEPS := $(if $(RUST_LLVM_MAJOR),llvm@$(RUST_LLVM_MAJOR),llvm)
# libxslt is a hard requirement, not a convenience: libxmlsec1 links it, and
# without the keg-only formula present the build resolves libxslt (and through
# it a second libxml2) from the macOS system copy. Two libxml2s in one process
# segfault the moment xmlsec touches a document parsed by the other one.
#
# cyrus-sasl is required for the same reason: without a libsasl2 that
# pkg-config can find, rdkafka's sasl2-sys falls back to `-L /usr/lib`, and that
# search path makes the linker take macOS's libxml2 and libxslt from the SDK.
RUST_DEPS := sccache keith/formulae/ld64.lld protobuf xmlsec1 cmake libxml2 libxslt cyrus-sasl $(RUST_LLVM_DEPS)
# What verify-rust-deps checks off macOS, where the system package manager
# installs the build dependencies (docs/development/GETTING_STARTED.md).
LINUX_BUILD_TOOLS := cmake pkg-config protoc xmlsec1
BREW_PREFIX := $(shell brew --prefix 2>/dev/null)
XML_PKG_CONFIG_PATH := $(BREW_PREFIX)/opt/libxml2/lib/pkgconfig:$(BREW_PREFIX)/opt/libxslt/lib/pkgconfig:$(BREW_PREFIX)/opt/libxmlsec1/lib/pkgconfig:$(BREW_PREFIX)/opt/cyrus-sasl/lib/pkgconfig
# Every cargo build make starts links the Homebrew XML libraries, never the
# macOS system copies.
ifeq ($(shell uname -s),Darwin)
ifneq ($(BREW_PREFIX),)
ifeq ($(findstring $(XML_PKG_CONFIG_PATH),$(PKG_CONFIG_PATH)),)
export PKG_CONFIG_PATH := $(XML_PKG_CONFIG_PATH)$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))
endif
endif
endif
CARGO_TOOLS := cargo-llvm-cov cargo-nextest cargo-audit cargo-deny cargo-watch
# Only clean-stale needs these, and a missing one costs disk, not a broken
# build, so a failed install is not fatal and verify-rust-deps and clean-stale
# only warn about it.
OPTIONAL_CARGO_TOOLS := cargo-sweep@0.8.0
# clean-stale keeps the newest incremental cache of each crate name and drops
# the others once no build touched them for this many hours,
INCREMENTAL_KEEP_HOURS ?= 168
# and other build artifacts untouched for this many days.
SWEEP_KEEP_DAYS ?= 7
# 1 makes clean-stale, and so make local and ci-happy-*, prune nothing.
SKIP_CLEAN_STALE ?= 0
# What verify-rust-deps checks besides the Homebrew formulae; ci-happy-quick
# narrows it to the cargo tools its checks run.
VERIFY_CARGO_TOOLS ?= $(CARGO_TOOLS)
VERIFY_LLVM_TOOLS ?= 1
DEPS := jq pre-commit gitleaks shellcheck
# Python packages the changelog tooling imports. Homebrew's python3 is
# externally managed (PEP 668), so a plain `pip install` into it fails; these go
# into a repo-local venv instead. lint-changelog falls back to whatever python3
# is on PATH when the venv is absent, which covers a developer whose python3
# already provides PyYAML and a clone where the venv could not be built.
# The pin is updated by hand, and the workflows under .github/workflows install
# the same version.
# `override` so a command-line VENV cannot point install-python-deps at another
# directory. An existing venv is never cleared, since it may be a developer's own.
override VENV := .venv
PYTHON_DEPS := PyYAML==6.0.2
COVERAGE_THRESHOLD ?= 37
WWW_DIR ?= www/default
WWW_DIRS := www/default
# Microsoft Entra tenant for `auth=saml`; no default, pass AZURE_TENANT=<tenant-guid>.
AZURE_TENANT ?=
RUST_LOG ?= debug
# Hex backup encryption key (32 bytes). Required at runtime; defaults to the file
# generated by `config-certs` (envs/backup_encryption_key) so local backups/restores
# work out of the box. Override via env or `make run-debug AS_BACKUP_ENCRYPTION_KEY=$$(openssl rand -hex 32)`.
AS_BACKUP_KEY_FILE ?= envs/backup_encryption_key
AS_BACKUP_ENCRYPTION_KEY ?= $(or $(AGENT_STREAM_BACKUP_ENCRYPTION_KEY),$(shell cat $(AS_BACKUP_KEY_FILE) 2>/dev/null))
# Hex master key (32 bytes) for encryption at rest. The generated config.toml enables
# encryption with key_source = "environment"; defaults to the file generated by
# `config-certs` (envs/master_key).
AS_MASTER_KEY_FILE ?= envs/master_key
AS_MASTER_KEY ?= $(or $(AGENT_STREAM_MASTER_KEY),$(shell cat $(AS_MASTER_KEY_FILE) 2>/dev/null))
export AS_MASTER_KEY
LLVM_COV ?= $(if $(RUST_LLVM_PREFIX),$(RUST_LLVM_PREFIX)/bin/llvm-cov,$(shell command -v llvm-cov 2>/dev/null))
LLVM_PROFDATA ?= $(if $(RUST_LLVM_PREFIX),$(RUST_LLVM_PREFIX)/bin/llvm-profdata,$(shell command -v llvm-profdata 2>/dev/null))
LLVM_COV_ENV := $(if $(LLVM_COV),LLVM_COV="$(LLVM_COV)") $(if $(LLVM_PROFDATA),LLVM_PROFDATA="$(LLVM_PROFDATA)")
COVERAGE_PROFILE_ARTIFACTS := target/llvm-cov-target/*.profraw target/llvm-cov-target/*-profraw-list target/llvm-cov-target/*.profdata
AS_TEST_MODE := true
AS_TEST_TOKEN := testkit-secret-token
AS_TEST_ENV := AS_TEST_MODE=$(AS_TEST_MODE) AS_TEST_TOKEN=$(AS_TEST_TOKEN)
# Default appliance URL when no x= and no h= are supplied.
TESTKIT_HOST ?= http://localhost:8080

# ==============================================================================
# Help
# ==============================================================================

help: ## Show this help message
	@echo ""
	@echo "$(BLUE)Agent Stream - Available Commands$(NC)"
	@echo "=============================================="
	@echo ""
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_-]+:.*##/ { printf "  $(GREEN)%-20s$(NC) %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@echo ""

# ==============================================================================
# Setup Commands
# ==============================================================================

install-rust-deps: ## Install Rust build toolchain dependencies (sccache, lld, etc.)
	@echo "$(BLUE)📦 Installing Rust build dependencies...$(NC)"
	@# Not silenced, for the same reason as $(DEPS) in install-deps: a formula that
	@# fails here is why verify-rust-deps or a build later cannot find its tool, and
	@# discarding the reason is what makes that look mysterious. Still non-fatal.
	@brew install $(RUST_DEPS) || echo "$(YELLOW)⚠️  brew could not install one or more of: $(RUST_DEPS). 'make verify-rust-deps' will name anything still missing.$(NC)"
	@rustup component add llvm-tools-preview
	@for tool in $(CARGO_TOOLS); do cargo install $$tool --locked; done
	@for tool in $(OPTIONAL_CARGO_TOOLS); do cargo install $$tool --locked || true; done
	@echo "$(GREEN)✅ Rust dependencies installed!$(NC)"

verify-rust-deps: ## Verify Rust build toolchain dependencies (sccache, lld, etc.)
	@echo "$(BLUE)📦 Verifying Rust build dependencies...$(NC)"
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		brew ls --version $(RUST_DEPS) 2>/dev/null || { echo "$(RED)❌ Rust dependencies are not installed. Please run 'make install-rust-deps' to install them.$(NC)"; exit 1; }; \
	else \
		for tool in $(LINUX_BUILD_TOOLS); do \
			command -v $$tool >/dev/null 2>&1 || { echo "$(RED)❌ $$tool not found. Install the build dependencies listed under 'Linux (native)' in docs/development/GETTING_STARTED.md.$(NC)"; exit 1; }; \
		done; \
	fi
	@for tool in $(VERIFY_CARGO_TOOLS); do \
		command -v $$tool >/dev/null 2>&1 || (echo "$(RED)❌ $$tool not found. Please run 'make install-rust-deps' to install it.$(NC)" && exit 1); \
	done
	@[ "$(VERIFY_LLVM_TOOLS)" = 0 ] || rustup component list --installed 2>/dev/null | grep -q llvm-tools || (echo "$(RED)❌ llvm-tools-preview not installed. Please run 'make install-rust-deps'.$(NC)" && exit 1)
	@for tool in $(OPTIONAL_CARGO_TOOLS); do \
		command -v $${tool%@*} >/dev/null 2>&1 || echo "$(YELLOW)⚠️  $${tool%@*} not found, so make clean-stale prunes only the incremental caches. Install it with 'cargo install $$tool --locked'.$(NC)"; \
	done
	@$(MAKE) --no-print-directory verify-xml-libs
	@echo "$(GREEN)✅ Rust dependencies verified!$(NC)"

verify-xml-libs: ## Verify libxml2/libxslt/libxmlsec1/libsasl2 resolve to a single Homebrew copy
	@echo "$(BLUE)🔍 Verifying XML library linkage...$(NC)"
	@if [ "$$(uname -s)" != "Darwin" ]; then \
		echo "$(GREEN)✅ Not macOS; system packages provide a single libxml2.$(NC)"; \
		exit 0; \
	fi
	@if [ -z "$(BREW_PREFIX)" ]; then \
		echo "$(RED)❌ Homebrew not found; cannot verify XML library linkage.$(NC)"; exit 1; \
	fi
	@for pc in libxml-2.0 libxslt xmlsec1-openssl libsasl2; do \
		libdir=$$(PKG_CONFIG_PATH="$(XML_PKG_CONFIG_PATH)" pkg-config --variable=libdir $$pc 2>/dev/null); \
		if [ -z "$$libdir" ]; then \
			echo "$(RED)❌ pkg-config cannot find $$pc. Run 'make install-rust-deps'.$(NC)"; exit 1; \
		fi; \
		case "$$libdir" in \
			$(BREW_PREFIX)/*) ;; \
			*) echo "$(RED)❌ $$pc resolves to $$libdir, outside $(BREW_PREFIX). Fix PKG_CONFIG_PATH.$(NC)"; exit 1;; \
		esac; \
	done
	@bin=; \
	for b in target/debug/agent-stream target/release/agent-stream; do \
		if [ -x "$$b" ] && { [ -z "$$bin" ] || [ "$$b" -nt "$$bin" ]; }; then bin=$$b; fi; \
	done; \
	if [ -z "$$bin" ]; then echo "$(YELLOW)⚠️  No agent-stream build yet, libxml2/libxslt link check skipped$(NC)"; exit 0; fi; \
	for lib in libxml2 libxslt; do \
		paths=$$(otool -L "$$bin" | awk -v lib="/$$lib." 'index($$1, lib) { print $$1 }'); \
		count=$$(printf '%s' "$$paths" | grep -c .); \
		if [ "$$count" -eq 0 ]; then echo "$(RED)❌ $$bin does not link $$lib$(NC)"; exit 1; fi; \
		if [ "$$count" -ne 1 ]; then \
			echo "$(RED)❌ $$bin links $$count copies of $$lib:$(NC)"; printf '%s\n' "$$paths"; \
			echo "$(RED)   Run 'make fix-xml-libs'.$(NC)"; exit 1; \
		fi; \
		path=$$paths; \
		case "$$path" in \
			$(BREW_PREFIX)/*) ;; \
			*) echo "$(RED)❌ $$bin links $$path, not Homebrew's $$lib. Run 'make fix-xml-libs'.$(NC)"; exit 1;; \
		esac; \
		if [ ! -e "$$path" ]; then echo "$(RED)❌ $$bin links $$path, which no longer exists (brew upgraded $$lib). Run 'make fix-xml-libs'.$(NC)"; exit 1; fi; \
		echo "  $$lib: $$path"; \
	done
	@echo "$(GREEN)✅ XML libraries resolve to a single Homebrew copy.$(NC)"

# Rebuilds only the crates that link the XML libraries (and so the binary), not
# the whole target dir. No verify-rust-deps first: its link check would fail on
# the very binary this target replaces.
fix-xml-libs: ## (macOS) Relink against Homebrew's libxml2/libxslt/libxmlsec1 after a wrong link or a brew upgrade
	@echo "$(BLUE)🔧 Relinking the XML libraries...$(NC)"
	@cargo clean -p libxml -p samael -p sasl2-sys
	@cargo build
	@$(MAKE) --no-print-directory verify-xml-libs

install-python-deps: ## Install the Python packages the changelog tooling needs, into .venv
	@echo "$(BLUE)🐍 Installing Python dependencies...$(NC)"
	@# Nothing here fails the build: a missing python3, a python3 that cannot build
	@# a venv and a pip that cannot reach the index all warn and return 0. The cost
	@# is only 'make lint-changelog', which guards itself and says so at the point
	@# of use. `.SHELLFLAGS` runs every recipe with -eu -o pipefail, so those
	@# guards are mandatory. Success is decided by
	@# importing yaml rather than by the venv existing: a venv whose pip install
	@# failed is present and empty, and reporting that as installed is what sends
	@# lint-changelog to a broken interpreter.
	@if ! command -v python3 >/dev/null 2>&1; then \
		echo "$(YELLOW)⚠️  python3 not found, skipping. 'make lint-changelog' will not work.$(NC)"; \
		echo "$(YELLOW)   Install it (brew install python3), then re-run 'make install-python-deps'.$(NC)"; \
		exit 0; \
	fi; \
	if ! python3 -c 'import ensurepip' >/dev/null 2>&1; then \
		echo "$(YELLOW)⚠️  python3 cannot create virtual environments, skipping. 'make lint-changelog' will not work.$(NC)"; \
		echo "$(YELLOW)   Debian and Ubuntu ship it separately: apt install python3-venv, then re-run 'make install-python-deps'.$(NC)"; \
		exit 0; \
	fi; \
	python3 -m venv $(VENV) || true; \
	if ! "$(VENV)/bin/python3" -c 'import sys' >/dev/null 2>&1; then \
		echo "$(YELLOW)⚠️  $(VENV) has no working python3 and was left as it is, packages included.$(NC)"; \
		echo "$(YELLOW)   Remove it (rm -rf $(VENV)) and re-run 'make install-python-deps' to rebuild it.$(NC)"; \
	fi; \
	if [ -x "$(VENV)/bin/python3" ]; then "$(VENV)/bin/python3" -m pip install --quiet $(PYTHON_DEPS) || true; fi; \
	if "$(VENV)/bin/python3" -c 'import yaml' >/dev/null 2>&1; then \
		echo "$(GREEN)✅ Python dependencies installed!$(NC)"; \
	elif python3 -c 'import yaml' >/dev/null 2>&1; then \
		echo "$(YELLOW)⚠️  The $(VENV) install did not complete; see the error above.$(NC)"; \
		echo "$(YELLOW)   'make lint-changelog' falls back to the python3 on PATH, which has PyYAML, so it still works.$(NC)"; \
	else \
		echo "$(YELLOW)⚠️  Python dependencies were NOT installed; see the error above.$(NC)"; \
		echo "$(YELLOW)   'make lint-changelog' will not work until 'make install-python-deps' succeeds.$(NC)"; \
	fi

# SKIP_GIT_HOOKS is the acknowledgement that you manage this repo's hooks
# yourself, and only 1, true or yes mean that; every other value installs hooks,
# so SKIP_GIT_HOOKS=0 does not silently skip them. Shared between
# install-git-hooks and the closing notice in install-deps so the two agree.
# Exported so the check reads it as shell data: pasted into the command text, a
# value carrying a quote, a backtick or a `$` would reshape the recipe.
export SKIP_GIT_HOOKS
SKIP_HOOKS_CHECK = skip_hooks=0; case "$$(printf '%s' "$${SKIP_GIT_HOOKS:-}" | tr 'A-Z' 'a-z')" in 1|true|yes) skip_hooks=1;; esac
SKIP_HOOKS_NOTICE = echo "$(YELLOW)⏭️  SKIP_GIT_HOOKS set: hooks were NOT installed. This repo's pre-commit checks, gitleaks included, will not run locally.$(NC)"

install-git-hooks: ## Install git hooks via pre-commit framework (SKIP_GIT_HOOKS=1 if you manage hooks yourself)
	@echo "$(BLUE)🔗 Installing git hooks...$(NC)"
	@# pre-commit writes to .git/hooks and refuses to install while core.hooksPath
	@# is set, since git reads hooks from that directory instead. This target does
	@# not move that setting aside for you: a dependency target that clears it
	@# loses it wherever it was set if it is killed before restoring it. So it
	@# refuses, prints the commands for the scope that actually holds the value,
	@# and never reports hooks git would ignore as installed. Presence of the key
	@# decides, not its value: `git config core.hooksPath ""` is set, resolves
	@# hooks against an empty path and runs none, and `git config --get` exits
	@# non-zero only when the key is absent.
	@set -e; \
	$(SKIP_HOOKS_CHECK); \
	if [ "$$skip_hooks" = 1 ]; then \
		$(SKIP_HOOKS_NOTICE); \
		exit 0; \
	fi; \
	command -v pre-commit >/dev/null 2>&1 || { \
		echo "$(RED)❌ pre-commit not found. Install it: brew install pre-commit$(NC)"; \
		exit 1; \
	}; \
	if hooks_path=$$(git config --get core.hooksPath); then \
		if git config --local --get core.hooksPath >/dev/null 2>&1; then scope="--local"; \
		elif git config --global --get core.hooksPath >/dev/null 2>&1; then scope="--global"; \
		else scope=""; fi; \
		origin=$$(git config --show-origin --get core.hooksPath 2>/dev/null | cut -f1 || true); \
		echo "$(RED)❌ core.hooksPath is set to '$$hooks_path'.$(NC)"; \
		echo "$(RED)   git reads hooks from there, so pre-commit refuses to install into .git/hooks and$(NC)"; \
		echo "$(RED)   this repo's checks, gitleaks included, will not run locally until you resolve it.$(NC)"; \
		if [ -n "$$scope" ]; then \
			echo "$(RED)   It is set in your $${scope#--} config. Either stop using it:$(NC)"; \
			echo "$(RED)     git config $$scope --unset-all core.hooksPath$(NC)"; \
			echo "$(RED)   or, if '$$hooks_path' chains to .git/hooks, install by hand once per clone:$(NC)"; \
			echo "$(RED)     git config $$scope --unset-all core.hooksPath$(NC)"; \
			echo "$(RED)     pre-commit install$(NC)"; \
			echo "$(RED)     git config $$scope core.hooksPath '$$hooks_path'$(NC)"; \
		else \
			echo "$(RED)   It comes from neither your local nor your global config, but from $${origin:-another config}.$(NC)"; \
			echo "$(RED)   Remove it there, or, if '$$hooks_path' chains to .git/hooks, run 'pre-commit install' by$(NC)"; \
			echo "$(RED)   hand with the setting removed and put it back afterwards.$(NC)"; \
		fi; \
		echo "$(RED)   Set in more than one scope, it has to be unset in each; this lists every file that sets it:$(NC)"; \
		echo "$(RED)     git config --show-origin --get-all core.hooksPath$(NC)"; \
		echo "$(RED)   or acknowledge that you manage this repo's hooks yourself:$(NC)"; \
		echo "$(RED)     make install-git-hooks SKIP_GIT_HOOKS=1$(NC)"; \
		exit 1; \
	fi; \
	pre-commit install; \
	echo "$(GREEN)✅ Git hooks installed!$(NC)"

install-deps: ## Install all local development dependencies (macOS)
	@echo "$(BLUE)📦 Installing dependencies...$(NC)"
	@# Every step runs in the body and has its result captured, so the run always
	@# reaches the closing lines and they name whatever is missing. Prerequisites
	@# would not: `.SHELLFLAGS` runs each recipe with -eu, so a failing
	@# install-rust-deps would take the target down before anything warned, leaving
	@# no hooks and no message. Run directly, those targets keep their own
	@# behaviour; only this target treats them as non-fatal, and only a refused
	@# hook install leaves this target non-zero. The brew step comes before the
	@# hooks step because $(DEPS) supplies the pre-commit it needs. brew is not
	@# silenced, because a formula that fails to install is why a later step cannot
	@# find its tool. install-rust-deps warns over its own brew failure and still
	@# exits 0, so its formulas are re-probed here the way verify-rust-deps does.
	@rust_ok=1; \
	$(MAKE) install-rust-deps || rust_ok=0; \
	if [ "$$rust_ok" = 1 ] && command -v brew >/dev/null 2>&1; then \
		brew ls --version $(RUST_DEPS) >/dev/null 2>&1 || rust_ok=0; \
	fi; \
	python_ok=1; \
	venv_ok=1; \
	$(MAKE) install-python-deps || python_ok=0; \
	if ! "$(VENV)/bin/python3" -c 'import yaml' >/dev/null 2>&1; then \
		venv_ok=0; \
		if ! python3 -c 'import yaml' >/dev/null 2>&1; then python_ok=0; fi; \
	fi; \
	brew_ok=1; \
	brew install $(DEPS) || { \
		brew_ok=0; \
		echo "$(YELLOW)⚠️  brew could not install one or more of: $(DEPS). The step that needs a missing tool will say so.$(NC)"; \
	}; \
	hooks_ok=1; \
	$(MAKE) install-git-hooks || hooks_ok=0; \
	$(SKIP_HOOKS_CHECK); \
	if [ "$$rust_ok" = 1 ] && [ "$$python_ok" = 1 ] && [ "$$venv_ok" = 1 ] && [ "$$brew_ok" = 1 ] && [ "$$hooks_ok" = 1 ] && [ "$$skip_hooks" = 0 ]; then \
		echo "$(GREEN)✅ Dependencies installed!$(NC)"; \
	else \
		echo "$(BLUE)📦 Dependency install finished, see the warnings below.$(NC)"; \
	fi; \
	if [ "$$rust_ok" = 0 ]; then \
		echo ""; \
		echo "$(YELLOW)⚠️  Rust build dependencies were NOT fully installed; see the error above.$(NC)"; \
		echo "$(YELLOW)   'make verify-rust-deps' names what is missing; re-run 'make install-rust-deps' to retry.$(NC)"; \
	fi; \
	if [ "$$brew_ok" = 0 ]; then \
		echo ""; \
		echo "$(YELLOW)⚠️  brew could not install one or more of: $(DEPS); see the error above.$(NC)"; \
		echo "$(YELLOW)   The step that needs a missing tool will say so; install it and re-run 'make install-deps'.$(NC)"; \
	fi; \
	if [ "$$hooks_ok" = 0 ]; then \
		echo ""; \
		echo "$(YELLOW)⚠️  Git hooks were NOT installed; see the error above.$(NC)"; \
		echo "$(YELLOW)   This repo's pre-commit checks, gitleaks included, will not run locally.$(NC)"; \
		echo "$(YELLOW)   Fix the error above and re-run 'make install-git-hooks', or acknowledge with SKIP_GIT_HOOKS=1.$(NC)"; \
	elif [ "$$skip_hooks" = 1 ]; then \
		echo ""; \
		$(SKIP_HOOKS_NOTICE); \
	fi; \
	if [ "$$python_ok" = 0 ]; then \
		echo ""; \
		echo "$(YELLOW)⚠️  Python dependencies were NOT installed; see the warning above.$(NC)"; \
		echo "$(YELLOW)   'make lint-changelog' will not work until 'make install-python-deps' succeeds.$(NC)"; \
	elif [ "$$venv_ok" = 0 ]; then \
		echo ""; \
		echo "$(YELLOW)⚠️  The $(VENV) install did not complete; see the warning above.$(NC)"; \
		echo "$(YELLOW)   'make lint-changelog' falls back to the python3 on PATH, which has PyYAML, so it still works.$(NC)"; \
		echo "$(YELLOW)   Re-run 'make install-python-deps' to repair $(VENV).$(NC)"; \
	fi; \
	if [ "$$hooks_ok" = 0 ]; then exit 1; fi

# ==============================================================================
# Build Commands
# ==============================================================================

cargo-build: verify-rust-deps ## Build the debug binary
	@echo "$(BLUE)📦 Building debug binary...$(NC)"
	@cargo build
	@$(MAKE) --no-print-directory verify-xml-libs
	@echo "$(GREEN)✅ Debug build completed!$(NC)"

cargo-build-ci: ## Build all Rust targets/features like CI
	@echo "$(BLUE)📦 Building all Rust targets and features...$(NC)"
	@cargo build --all-targets --all-features
	@echo "$(GREEN)✅ CI-equivalent Rust build completed!$(NC)"

cargo-release: verify-rust-deps ## Build the release binary
	@echo "$(BLUE)📦 Building release binary...$(NC)"
	@cargo build --release
	@$(MAKE) --no-print-directory verify-xml-libs
	@echo "$(GREEN)✅ Release build completed!$(NC)"

npm-install: ## Install frontend npm dependencies
	@echo "$(BLUE)📦 Installing npm dependencies...$(NC)"
	@cd $(WWW_DIR) && npm install
	@echo "$(GREEN)✅ npm install completed!$(NC)"

npm-install-ci: ## Install frontend npm dependencies (npm ci)
	@echo "$(BLUE)📦 Installing npm dependencies with npm ci...$(NC)"
	@cd $(WWW_DIR) && npm ci
	@echo "$(GREEN)✅ npm ci completed!$(NC)"

www: ## Build the frontend app
	@echo "$(BLUE)📦 Building frontend app...$(NC)"
	@./$(WWW_DIR)/build.sh
	@echo "$(GREEN)✅ Dashboard build completed!$(NC)"

www-rebuild: ## Delete $(WWW_DIR)/build, rebuild UI, and refresh local env config
	@echo "$(BLUE)🗑️  Removing $(WWW_DIR)/build...$(NC)"
	@rm -rf $(WWW_DIR)/build
	@echo "$(BLUE)📦 Rebuilding frontend app...$(NC)"
	@./$(WWW_DIR)/build.sh
	@echo "$(BLUE)🔧 Refreshing local env config with new build path...$(NC)"
	@./scripts/_prepare.sh debug envs/local
	@echo "$(GREEN)✅ UI rebuilt and local env updated!$(NC)"

# ==============================================================================
# Config Commands
# ==============================================================================

config-certs: ## Prepare TLS certificates, backup encryption key and encryption-at-rest master key for local development
	@echo "$(BLUE)🔐 Setting up TLS certificates...$(NC)"
	@./scripts/_certs.sh
	@echo "$(GREEN)✅ TLS certificates ready!$(NC)"

config-debug: config-certs www ## Full debug environment setup (deps + build + config)
	@echo "$(BLUE)🔧 Configuring debug environment...$(NC)"
	@./scripts/_prepare.sh debug envs/local
	@echo "$(GREEN)✅ Debug environment ready!$(NC)"

config-debug-dev: config-certs ## Debug environment setup without static frontend build (for dev server)
	@echo "$(BLUE)🔧 Configuring debug environment (dev mode)...$(NC)"
	@./scripts/_prepare.sh debug envs/local
	@echo "$(GREEN)✅ Debug dev environment ready!$(NC)"

config-debug-x: config-certs www ## Debug setup for a specific instance (x=1, x=my-tests, etc.)
	@echo "$(BLUE)🔧 Configuring debug instance $(or $(x),1)...$(NC)"
	@./scripts/_prepare.sh debug envs/local-$(or $(x),1)
	@echo "$(GREEN)✅ Debug instance $(or $(x),1) ready!$(NC)"

config-release: config-certs www cargo-release ## Full release environment setup (deps + build + config)
	@echo "$(BLUE)🔧 Configuring release environment...$(NC)"
	@./scripts/_prepare.sh release envs/local
	@echo "$(GREEN)✅ Release environment ready!$(NC)"

config-docker: config-certs .docker-local ## Docker environment setup (envs/docker); builds the image first
	@echo "$(BLUE)🔧 Configuring Docker environment...$(NC)"
	@./scripts/_prepare.sh docker envs/docker
	@echo "$(GREEN)✅ Docker environment ready!$(NC)"

config-test: config-certs ## Configure isolated test environment (envs/local-tests)
	@echo "$(BLUE)🔧 Configuring test environment...$(NC)"
	@echo "$(GREEN)✅ Test environment ready!$(NC)"

# ==============================================================================
# Run Commands
# ==============================================================================

run-debug: config-certs ## Run in debug mode; x=name for named instance; o=1 forces browser reopen; auth=saml enables SAML (requires AZURE_TENANT=<tenant-guid>); tk=1 enables test-auth (AS_TEST_MODE/TOKEN) (builds www + cargo)
	@$(MAKE) www
	@cargo build
	@[ -n "$(o)" ] && rm -f "envs/local$(if $(x),-$(x),)/.browser_opened" || true
	@if [ -n "$(x)" ]; then \
		echo "$(BLUE)🔧 Configuring debug instance $(x)...$(NC)"; \
		./scripts/_prepare.sh debug envs/local-$(x); \
		echo "$(GREEN)✅ Debug instance $(x) ready!$(NC)"; \
	else \
		echo "$(BLUE)🔧 Configuring debug environment (dev mode)...$(NC)"; \
		./scripts/_prepare.sh debug envs/local; \
		echo "$(GREEN)✅ Debug dev environment ready!$(NC)"; \
	fi
	@if [ "$(auth)" = "saml" ]; then ./scripts/_saml-setup.sh "envs/local$(if $(x),-$(x),)" "$(AZURE_TENANT)"; fi
	@[ "$(auth)" = "passkey" ] && ./scripts/_passkey-setup.sh "envs/local$(if $(x),-$(x),)" || true
	@if [ -n "$(x)" ]; then \
		RUST_LOG="$(RUST_LOG)" AS_BACKUP_ENCRYPTION_KEY="$(AS_BACKUP_ENCRYPTION_KEY)"$(if $(filter 1,$(tk)), $(AS_TEST_ENV),) ./scripts/l-run-debug.sh $(x); \
	else \
		RUST_LOG="$(RUST_LOG)" AS_BACKUP_ENCRYPTION_KEY="$(AS_BACKUP_ENCRYPTION_KEY)"$(if $(filter 1,$(tk)), $(AS_TEST_ENV),) ./scripts/l-run-debug.sh; \
	fi

run-watch: config-certs ## Run with cargo watch (auto-rebuild/restart on Rust changes); x=name for named instance; o=1 forces browser reopen; auth=saml enables SAML (requires AZURE_TENANT=<tenant-guid>); tk=1 enables test-auth
	@command -v cargo-watch >/dev/null 2>&1 || (echo "$(RED)❌ cargo-watch is not installed. Run: make install-rust-deps$(NC)" && exit 1)
	@$(MAKE) www
	@[ -n "$(o)" ] && rm -f "envs/local$(if $(x),-$(x),)/.browser_opened" || true
	@if [ -n "$(x)" ]; then \
		echo "$(BLUE)🔧 Configuring watch instance $(x)...$(NC)"; \
		./scripts/_prepare.sh debug envs/local-$(x); \
		echo "$(GREEN)✅ Watch instance $(x) ready!$(NC)"; \
	else \
		echo "$(BLUE)🔧 Configuring watch environment (dev mode)...$(NC)"; \
		./scripts/_prepare.sh debug envs/local; \
		echo "$(GREEN)✅ Watch dev environment ready!$(NC)"; \
	fi
	@if [ "$(auth)" = "saml" ]; then ./scripts/_saml-setup.sh "envs/local$(if $(x),-$(x),)" "$(AZURE_TENANT)"; fi
	@[ "$(auth)" = "passkey" ] && ./scripts/_passkey-setup.sh "envs/local$(if $(x),-$(x),)" || true
	@if [ -n "$(x)" ]; then \
		RUST_LOG="$(RUST_LOG)" AS_BACKUP_ENCRYPTION_KEY="$(AS_BACKUP_ENCRYPTION_KEY)"$(if $(filter 1,$(tk)), $(AS_TEST_ENV),) ./scripts/l-run-watch.sh $(x); \
	else \
		RUST_LOG="$(RUST_LOG)" AS_BACKUP_ENCRYPTION_KEY="$(AS_BACKUP_ENCRYPTION_KEY)"$(if $(filter 1,$(tk)), $(AS_TEST_ENV),) ./scripts/l-run-watch.sh; \
	fi

run-release: config-release ## Run locally (release mode); tk=1 enables test-auth
	@RUST_LOG="$(RUST_LOG)" AS_BACKUP_ENCRYPTION_KEY="$(AS_BACKUP_ENCRYPTION_KEY)"$(if $(filter 1,$(tk)), $(AS_TEST_ENV),) ./scripts/l-run-release.sh

www-dev: www ## Run the frontend app in development mode
	@echo "$(BLUE)🚀 Starting frontend dev server...$(NC)"
	@cd $(WWW_DIR) && npm start

# ==============================================================================
# Docker Commands
# ==============================================================================

.docker-local: Cargo.toml Cargo.lock Dockerfile $(shell find src -name '*.rs' 2>/dev/null)
	@echo "$(BLUE)🐳 Building Docker image locally...$(NC)"
	@./scripts/d-build.sh --name agent-stream --folder . --version local --dockerfile Dockerfile
	@touch $@
	@echo "$(GREEN)✅ Docker image built!$(NC)"

.docker-local-dev: Cargo.toml Cargo.lock Dockerfile.dev $(shell find src -name '*.rs' 2>/dev/null)
	@echo "$(BLUE)🐳 Building Docker dev image locally...$(NC)"
	@./scripts/d-build.sh --name agent-stream --folder . --version local-dev --dockerfile Dockerfile.dev
	@touch $@
	@echo "$(GREEN)✅ Docker dev image built!$(NC)"

docker-build-local: .docker-local ## Build Docker image locally (Dockerfile); skips if up-to-date

docker-build-local-dev: .docker-local-dev ## Build Docker dev image locally (Dockerfile.dev); skips if up-to-date

docker-rebuild-local: ## Force rebuild Docker image (Dockerfile)
	@rm -f .docker-local
	@$(MAKE) .docker-local

docker-rebuild-local-dev: ## Force rebuild Docker dev image (Dockerfile.dev)
	@rm -f .docker-local-dev
	@$(MAKE) .docker-local-dev

docker-run: config-docker ## Run in Docker (auto-rebuilds if sources changed)
	@./scripts/d-run.sh

docker-run-dev: config-certs .docker-local-dev ## Run in Docker dev mode (debug build, faster; auto-rebuilds if sources changed)
	@TAG=agent-stream:local-dev ./scripts/_prepare.sh docker envs/docker
	@TAG=agent-stream:local-dev ./scripts/d-run.sh

docker-shell: ## Shell into a Docker container for debugging
	@./scripts/d-shell.sh

docker-network: ## Create the Docker network (agent-network)
	@docker network create agent-network 2>/dev/null || echo "Network agent-network already exists."

# Run a cargo test command and always clean up www/src/generated afterward
# (the ts-rs export macros write files there during every test compilation).
# Usage: $(call rust_test,cargo test --lib)
define rust_test
@set +e; $(1); STATUS=$$?; rm -rf www/src/generated; exit $$STATUS
endef

# ==============================================================================
# Testing Commands
# ==============================================================================

test-all: test npm-test ui-test ## Run all tests (Rust + npm + UI)
	@echo "$(GREEN)✅ All tests completed!$(NC)"

test: config-test ## Run all Rust tests (use test=name to filter)
	@echo "$(BLUE)🧪 Running tests...$(NC)"
ifdef test
	$(call rust_test,cargo test --no-fail-fast --all-targets --all-features -- $(test))
else
	$(call rust_test,cargo test --no-fail-fast --all-targets --all-features)
endif
	@echo "$(GREEN)✅ Tests completed!$(NC)"

test-unit: config-test ## Run unit tests only
	@echo "$(BLUE)🧪 Running unit tests...$(NC)"
	$(call rust_test,cargo test --lib)
	@echo "$(GREEN)✅ Unit tests completed!$(NC)"

test-bins: config-test ## Run binary tests only
	@echo "$(BLUE)🧪 Running binary tests...$(NC)"
	$(call rust_test,cargo test --bins)
	@echo "$(GREEN)✅ Binary tests completed!$(NC)"

test-module: config-test ## Run the unit and component tests whose name matches test=<name>, built as make test builds them
	@if [ -z "$(test)" ]; then echo "$(RED)❌ Pass test=<name>, such as test=observability::trace_context::$(NC)"; exit 1; fi
	@echo "$(BLUE)🧪 Running tests matching $(test)...$(NC)"
	$(call rust_test,cargo test --no-fail-fast --all-features --bin agent-stream -- $(test))
	@echo "$(GREEN)✅ Tests matching $(test) completed!$(NC)"

test-integration: ## Run the end-to-end testkit (self-hosted appliance via docker-compose)
	@echo "$(BLUE)🧪 Running integration tests...$(NC)"
	@cd tests/appliance && ./run.sh managed
	@echo "$(GREEN)✅ Integration tests completed!$(NC)"

test-policies: config-test ## Run policy engine tests
	@echo "$(BLUE)🧪 Running policy tests...$(NC)"
	@cargo test --package agent-stream --lib policies::opa::tests
	@echo "$(GREEN)✅ Policy tests completed!$(NC)"

test-junit: config-test ## Run tests with nextest and emit JUnit XML (test-results.xml)
	@echo "$(BLUE)🧪 Running tests with JUnit output...$(NC)"
	$(call rust_test,cargo nextest run --no-fail-fast --all-features --profile ci)
	@echo "$(GREEN)✅ JUnit report written to test-results.xml$(NC)"

test-rust-ci: config-test ## Run the CI Rust test flow locally (coverage + surface BDD)
	@echo "$(BLUE)🧪 Running CI Rust test flow...$(NC)"
	@rm -f coverage.xml surface_bdd_test.log $(COVERAGE_PROFILE_ARTIFACTS)
	@set +e; $(LLVM_COV_ENV) cargo llvm-cov nextest --no-clean --no-fail-fast --all-features -P ci --cobertura --output-path coverage.xml --fail-under-lines $(COVERAGE_THRESHOLD) 2>&1 | tee test.log; STATUS=$${PIPESTATUS[0]}; \
	  cp target/llvm-cov-target/nextest/ci/test-results.xml test-results.xml 2>/dev/null || cp target/nextest/ci/test-results.xml test-results.xml 2>/dev/null || true; \
	  if [[ -s coverage.xml ]]; then COV=$$(grep -m1 'line-rate=' coverage.xml | sed 's/.*line-rate="\([0-9.]*\)".*/\1/' | awk '{printf "%.2f%%", $$1*100}'); fi; \
	  echo "$(BLUE)📊 Lines coverage: $${COV:-0.00%}$(NC)"; \
	  BDD_MAX_CONCURRENT_SCENARIOS=$${BDD_MAX_CONCURRENT_SCENARIOS:-1} $(LLVM_COV_ENV) cargo llvm-cov test --no-clean --test surface_bdd 2>&1 | tee surface_bdd_test.log; BDD_STATUS=$${PIPESTATUS[0]}; \
	  echo "cargo llvm-cov test --test surface_bdd exit status: $${BDD_STATUS}"; \
	  if [[ $$STATUS -ne 0 || $$BDD_STATUS -ne 0 ]]; then echo "$(RED)❌ Test failures: unit/integration=$$STATUS bdd=$$BDD_STATUS$(NC)"; exit 1; fi
	@echo "$(GREEN)✅ CI Rust test flow passed!$(NC)"

lint-bdd-gherkin: ## Run BDD/Gherkin inventory lint like CI
	@echo "$(BLUE)📎 Running BDD/Gherkin lint...$(NC)"
	@python3 -m py_compile scripts/bdd-gherkin.py
	@scripts/bdd-gherkin.py --self-test
	@scripts/bdd-gherkin.py --lint
	@echo "$(GREEN)✅ BDD/Gherkin lint passed!$(NC)"

test-bdd: config-test ## Run executable surface BDD scenarios
	@echo "$(BLUE)🧪 Running surface BDD scenarios...$(NC)"
	@BDD_MAX_CONCURRENT_SCENARIOS=$${BDD_MAX_CONCURRENT_SCENARIOS:-1} cargo test --test surface_bdd
	@echo "$(GREEN)✅ Surface BDD scenarios passed!$(NC)"

test-coverage: config-test ## Run tests with coverage + JUnit report (mirrors CI; outputs coverage.xml + test-results.xml)
	@echo "$(BLUE)🧪 Running tests with coverage...$(NC)"
	@rm -f coverage.xml $(COVERAGE_PROFILE_ARTIFACTS)
	@set +e; $(LLVM_COV_ENV) cargo llvm-cov nextest --no-clean --no-fail-fast --all-features -P ci --cobertura --output-path coverage.xml --fail-under-lines $(COVERAGE_THRESHOLD) 2>&1 | tee test.log; STATUS=$${PIPESTATUS[0]}; \
	  cp target/llvm-cov-target/nextest/ci/test-results.xml test-results.xml 2>/dev/null || cp target/nextest/ci/test-results.xml test-results.xml 2>/dev/null || true; \
	  COV=$$(grep -m1 'line-rate=' coverage.xml | sed 's/.*line-rate="\([0-9.]*\)".*/\1/' | awk '{printf "%.2f%%", $$1*100}'); echo "$(BLUE)📊 Lines coverage: $${COV}$(NC)"; \
	  rm -rf www/src/generated; \
	  exit $$STATUS
	@echo "$(GREEN)✅ Coverage completed! JUnit report written to test-results.xml$(NC)"

npm-test: npm-install ## Run frontend unit tests
	@echo "$(BLUE)🧪 Running npm tests...$(NC)"
	@cd $(WWW_DIR) && npm test -- --watchAll=false
	@echo "$(GREEN)✅ npm tests passed!$(NC)"

npm-test-ci: npm-install-ci ## Run frontend unit tests with JUnit output (CI mode)
	@echo "$(BLUE)🧪 Running npm tests (CI mode)...$(NC)"
	@cd $(WWW_DIR) && JEST_JUNIT_OUTPUT_DIR=. JEST_JUNIT_OUTPUT_NAME=frontend-test-results.xml npm run test:ci
	@echo "$(GREEN)✅ npm tests (CI mode) passed!$(NC)"

npm-build: npm-install ## Build the frontend app via npm
	@echo "$(BLUE)📦 Running npm build...$(NC)"
	@cd $(WWW_DIR) && npm run build
	@echo "$(GREEN)✅ npm build passed!$(NC)"

npm-build-ci: npm-install-ci ## Build the frontend app via npm (CI mode)
	@echo "$(BLUE)📦 Running npm build (CI mode)...$(NC)"
	@cd $(WWW_DIR) && CI=true npm run build
	@echo "$(GREEN)✅ npm build (CI mode) passed!$(NC)"

ui-test: config-test ## Run UI automation tests (boots gateway in test mode, runs Playwright, tears down)
	@./scripts/l-run-ui-tests.sh
	@echo "$(GREEN)✅ UI tests completed! Run 'make ui-test-report' to view the report.$(NC)"

ui-test-headed: ## Run UI tests with visible browser
	@echo "$(BLUE)🧪 Running UI tests (headed mode)...$(NC)"
	@cd ui-tests && npm install --silent
	@cd ui-tests && npm run test:ui:headed

ui-test-report: ## Open the latest UI test HTML report
	@echo "$(BLUE)📊 Opening UI test report...$(NC)"
	@cd ui-tests && npm run test:ui:report

# ==============================================================================
# Code Quality Commands
# ==============================================================================

clippy: ## Run Clippy linter (autofix)
	@echo "$(BLUE)📎 Running Clippy...$(NC)"
	@cargo clippy --all-targets --all-features --fix --allow-dirty -- -D warnings
	@echo "$(GREEN)✅ Clippy passed!$(NC)"

clippy-ci: ## Run Clippy linter like CI (no autofix, warnings fail)
	@echo "$(BLUE)📎 Running Clippy (CI mode)...$(NC)"
	@cargo clippy --all-targets --all-features -- -D warnings
	@echo "$(GREEN)✅ Clippy CI passed!$(NC)"

fmt: ## Format Rust and frontend code
	@echo "$(BLUE)✨ Formatting code...$(NC)"
	@cargo fmt --all
	@echo "$(BLUE)  📂 Formatting $(WWW_DIR)...$(NC)"
	@(cd $(WWW_DIR) && npm install --silent && npm run format 2>&1 | grep -vF '(unchanged)') || true
	@echo "$(GREEN)✅ Code formatted!$(NC)"

fmt-check: ## Check Rust and frontend formatting (all apps, no changes)
	@echo "$(BLUE)🔍 Checking code format...$(NC)"
	@cargo fmt --all -- --check
	@for dir in $(WWW_DIRS); do \
		echo "$(BLUE)  📂 Checking format in $$dir...$(NC)"; \
		(cd $$dir && npm ci --silent && npm run format:check --if-present) || true; \
	done
	@echo "$(GREEN)✅ Format check passed!$(NC)"

npm-lint: ## Run ESLint on frontend app (autofix)
	@echo "$(BLUE)📎 Running npm lint:fix...$(NC)"
	@echo "$(BLUE)  📂 Linting $(WWW_DIR)...$(NC)"
	@cd $(WWW_DIR) && npm install --silent && npm run lint:fix
	@echo "$(GREEN)✅ npm lint passed!$(NC)"

npm-lint-ci: ## Run ESLint on frontend app like CI (no autofix, fails on errors)
	@echo "$(BLUE)📎 Running npm lint...$(NC)"
	@cd $(WWW_DIR) && npm run lint
	@echo "$(GREEN)✅ CI-equivalent npm lint passed!$(NC)"

shellcheck: ## Lint all Bash scripts with ShellCheck (fails on warnings)
	@echo "$(BLUE)📎 Running ShellCheck...$(NC)"
	@command -v shellcheck >/dev/null 2>&1 || { \
		echo "$(RED)❌ shellcheck not found — install it (brew install shellcheck / apt-get install shellcheck)$(NC)"; \
		exit 1; \
	}
	@shellcheck --severity=warning $$(git ls-files -- '*.sh')
	@echo "$(GREEN)✅ ShellCheck passed!$(NC)"

lint-changelog: ## Validate changelog fragments like CI, requiring the current branch's fragment (needs PyYAML: run 'make install-python-deps')
	@echo "$(BLUE)📝 Validating changelog fragments...$(NC)"
	@if [ -x "$(VENV)/bin/python3" ] && "$(VENV)/bin/python3" -c 'import yaml' >/dev/null 2>&1; then py="$(VENV)/bin/python3"; else py="python3"; fi; \
	command -v "$$py" >/dev/null 2>&1 || { \
		echo "$(RED)❌ python3 not found. Install it (brew install python3), then run 'make install-python-deps'$(NC)"; \
		exit 1; \
	}; \
	"$$py" -c 'import yaml' 2>/dev/null || { \
		echo "$(RED)❌ PyYAML not found. Run 'make install-python-deps'$(NC)"; \
		exit 1; \
	}; \
	branch="$$(git rev-parse --abbrev-ref HEAD)"; \
	"$$py" .github/scripts/changelog.py check; \
	if [ "$$branch" != "main" ] && [ "$$branch" != "HEAD" ]; then \
		"$$py" .github/scripts/changelog.py check --require "$$branch"; \
	fi
	@echo "$(GREEN)✅ Changelog fragments are valid!$(NC)"

lint: ## Run all linters (format check + Clippy + ESLint + ShellCheck + changelog)
	@$(MAKE) fmt-check
	@$(MAKE) clippy
	@$(MAKE) npm-lint
	@$(MAKE) shellcheck
	@$(MAKE) lint-changelog

audit: ## Run security audit (manage ignores in .cargo/audit.toml)
	@echo "$(BLUE)🔍 Running security audit...$(NC)"
	@cargo audit
	@echo "$(BLUE)  Auditing $(WWW_DIR)...$(NC)"
	@(cd $(WWW_DIR) && npm audit --omit=dev 2>/dev/null) || true
	@echo "$(GREEN)✅ Security audit passed!$(NC)"

license-check: ## Check dependency licenses (manage exceptions in deny.toml)
	@echo "$(BLUE)🔍 Checking dependency licenses...$(NC)"
	@cargo deny check licenses
	@echo "$(GREEN)✅ License check passed!$(NC)"

audit-fix: ## Update Rust and frontend deps to patched versions and re-audit
	@echo "$(BLUE)🔍 Updating dependencies and re-auditing...$(NC)"
	@cargo update
	@cargo audit
	@echo "$(BLUE)  Fixing $(WWW_DIR)...$(NC)"
	@(cd $(WWW_DIR) && npm install --silent && npm audit fix --omit=dev 2>/dev/null) || true
	@echo "$(GREEN)✅ Security audit fixed!$(NC)"

check: ## Run cargo check for fast compilation verification
	@echo "$(BLUE)🔍 Running cargo check...$(NC)"
	@cargo check --all-targets --all-features
	@echo "$(GREEN)✅ Check passed!$(NC)"

# --- All-frontend targets: operate on every WWW_DIRS entry ---

fmt-www-all: ## Format Rust and all frontend apps
	@echo "$(BLUE)✨ Formatting code...$(NC)"
	@cargo fmt --all
	@for dir in $(WWW_DIRS); do \
		echo "$(BLUE)  📂 Formatting $$dir...$(NC)"; \
		(cd $$dir && npm install --silent && npm run format 2>&1 | grep -vF '(unchanged)') || true; \
	done
	@echo "$(GREEN)✅ Code formatted!$(NC)"

npm-lint-www-all: ## Run ESLint on all frontend apps (autofix)
	@echo "$(BLUE)📎 Running npm lint:fix...$(NC)"
	@for dir in $(WWW_DIRS); do \
		echo "$(BLUE)  📂 Linting $$dir...$(NC)"; \
		(cd $$dir && npm install --silent && npm run lint:fix --if-present 2>&1 | grep -vF '(unchanged)') || true; \
	done
	@echo "$(GREEN)✅ npm lint passed!$(NC)"

audit-www-all: ## Run Rust and frontend security audit (all apps)
	@echo "$(BLUE)🔍 Running security audit...$(NC)"
	@cargo audit
	@for dir in $(WWW_DIRS); do \
		echo "$(BLUE)  Auditing $$dir...$(NC)"; \
		(cd $$dir && npm ci --silent && npm audit --omit=dev 2>/dev/null) || true; \
	done
	@echo "$(GREEN)✅ Security audit passed!$(NC)"

audit-fix-www-all: ## Update Rust and frontend deps to patched versions (all apps)
	@echo "$(BLUE)🔍 Updating dependencies and re-auditing...$(NC)"
	@cargo update
	@cargo audit
	@for dir in $(WWW_DIRS); do \
		echo "$(BLUE)  Fixing $$dir...$(NC)"; \
		(cd $$dir && npm install --silent && npm audit fix --omit=dev 2>/dev/null) || true; \
	done
	@echo "$(GREEN)✅ Security audit fixed!$(NC)"

# ==============================================================================
# Quality Gates
# ==============================================================================

# --- CI targets: check-only, mirrors the CI pipeline ---

node-ci: ## Run CI frontend checks locally (npm ci + lint + build + test)
	@$(MAKE) npm-install-ci
	@$(MAKE) npm-lint-ci
	@$(MAKE) npm-build-ci
	@$(MAKE) npm-test-ci
	@echo "$(GREEN)✅ CI frontend checks passed!$(NC)"

rust-ci: ## Run CI Rust checks locally (fmt, check, clippy, audit, BDD lint, build, test)
	@$(MAKE) fmt-check
	@$(MAKE) check
	@$(MAKE) clippy-ci
	@$(MAKE) lint-bdd-gherkin
	@$(MAKE) audit
	@$(MAKE) cargo-build-ci
	@$(MAKE) test-rust-ci
	@echo "$(GREEN)✅ CI Rust checks passed!$(NC)"

ci: ## Run fast local preflight for frontend, Rust, and BDD checks
	@$(MAKE) node-ci
	@$(MAKE) rust-ci
	@echo "$(GREEN)✅ Local CI preflight passed!$(NC)"

confidence-fast: ## Run the fast release-confidence suite (frontend + Rust + BDD)
	@$(MAKE) ci
	@echo "$(GREEN)✅ Fast release-confidence suite passed!$(NC)"

confidence-full: ## Run the full release-confidence suite, including the appliance testkit
	@$(MAKE) confidence-fast
	@$(MAKE) test-integration
	@echo "$(GREEN)✅ Full release-confidence suite passed!$(NC)"

# --- ci-happy: each target runs one job of .github/workflows/{ci,checks,release-guards}.yml
# with that job's own commands. Keep them in step with the workflows. Not mirrored:
# the smoke job (non-blocking in CI, and it takes port 8443 and rewrites envs/local),
# rust-scan (needs repository secrets), the PR title check and the release workflows.
# Unlike CI, the tools are the ones installed locally, not CI's pinned versions.

# The commit the changelog job diffs the branch against, as CI diffs the PR base.
CI_BASE ?= origin/main
# Clippy builds into a target directory of its own, so it runs beside the tests
# instead of waiting on the lock of theirs.
CI_CLIPPY_TARGET_DIR ?= target/ci-clippy
# The venv's python3 only when it can import PyYAML, as lint-changelog chooses.
CHANGELOG_PY = $(if $(shell [ -x "$(VENV)/bin/python3" ] && "$(VENV)/bin/python3" -c 'import yaml' >/dev/null 2>&1 && echo yes),$(VENV)/bin/python3,python3)

ci-fmt: ## CI job fmt: rustfmt check
	@cargo fmt --all -- --check

ci-clippy: ## CI job clippy-all-targets: Clippy on the binary, the surface BDD target and the BDD support target, warnings fail
	@for target in "--bin agent-stream" "--test surface_bdd" "--test bdd_support_tests"; do \
		echo "$(BLUE)📎 cargo clippy $$target$(NC)"; \
		CARGO_TARGET_DIR=$(CI_CLIPPY_TARGET_DIR) cargo clippy $$target --all-features -- -D warnings; \
	done

ci-audit: ## CI job audit: cargo audit of the Rust dependencies
	@cargo audit

ci-deny: ## CI job cargo-deny: bans, licenses and sources
	@cargo deny check bans licenses sources

ci-frontend: ## CI job frontend: npm ci, audit (non-blocking), format check, lint, test, build
	@cd $(WWW_DIR) && npm ci
	@cd $(WWW_DIR) && npm audit --omit=dev --audit-level=high || echo "$(YELLOW)⚠️  npm audit found advisories (non-blocking, as in CI)$(NC)"
	@cd $(WWW_DIR) && npm run format:check
	@cd $(WWW_DIR) && npm run lint
	@cd $(WWW_DIR) && CI=true npm test -- --watchAll=false
	@cd $(WWW_DIR) && npm run build

ci-frontend-lint: ## The frontend job's install, format check and lint, without its tests and build
	@cd $(WWW_DIR) && npm ci
	@cd $(WWW_DIR) && npm run format:check
	@cd $(WWW_DIR) && npm run lint

ci-docs: ## CI job docs: local links and documented Make targets
	@python3 .github/scripts/check_docs.py

ci-gherkin: ## CI job gherkin: the linter's self-test, then the feature files and step bindings
	@python3 -m py_compile scripts/bdd-gherkin.py
	@python3 scripts/bdd-gherkin.py --self-test
	@python3 scripts/bdd-gherkin.py --lint

ci-changelog: ## CI job changelog: validator tests, then, off main, the release check and a committed fragment for this branch against CI_BASE (needs PyYAML: run 'make install-python-deps')
	@$(CHANGELOG_PY) -m unittest discover -s .github/scripts -p 'test_*.py'
	@branch="$$(git rev-parse --abbrev-ref HEAD)"; \
	if [ "$$branch" != "main" ] && [ "$$branch" != "HEAD" ]; then \
		$(CHANGELOG_PY) .github/scripts/changelog.py check; \
		if git diff --name-only "$(CI_BASE)...HEAD" | grep -Fxq "CHANGELOG.md"; then \
			echo "$(RED)❌ Update changelog fragments, not CHANGELOG.md directly$(NC)"; exit 1; \
		fi; \
		fragment=".changelog/wip/$${branch//\//_}.yaml"; \
		git diff --name-status --find-renames --diff-filter=AMR "$(CI_BASE)...HEAD" | awk -F '\t' -v expected="$$fragment" ' \
			($$1 == "A" || $$1 == "M") && $$2 == expected { found = 1 } \
			$$1 ~ /^R[0-9]+$$/ && $$3 == expected { found = 1 } \
			END { exit !found }' || { echo "$(RED)❌ Commit a change to $$fragment (CI compares $(CI_BASE)...HEAD)$(NC)"; exit 1; }; \
		$(CHANGELOG_PY) .github/scripts/changelog.py check --require "$$branch"; \
	fi

ci-toolchain: ## CI job release guards: workflow toolchain pins match the MSRV
	@bash scripts/check-toolchain-sync.sh

ci-local-tooling: ## CI job local-tooling: tests of scripts/local/parallel.sh, the runner behind make local and ci-happy-*, of scripts/local/clean-stale.sh, and of make install-deps and install-git-hooks
	@bash scripts/local/test-parallel.sh
	@bash scripts/local/test-clean-stale.sh
	@bash scripts/local/test-install-deps.sh

ci-test: ## CI job test: unit and component tests of the appliance binary (needs make config-test)
	@cargo test --bin agent-stream --all-features --no-run
	$(call rust_test,cargo test --bin agent-stream --all-features --no-fail-fast)

ci-coverage: ## CI job coverage: line coverage of the appliance binary against COVERAGE_THRESHOLD (needs make config-test)
	$(call rust_test,$(LLVM_COV_ENV) cargo llvm-cov --bin agent-stream --all-features --summary-only --fail-under-lines $(COVERAGE_THRESHOLD))

ci-surface-bdd: ## CI job surface-bdd: the surface BDD suite
	@cargo test --test surface_bdd

# The groups run side by side (scripts/local/parallel.sh; logs in tmp/local/latest/).
# Coverage runs the same tests as ci-test (CI runs both), so ci-test is left out.
# Coverage builds in target/llvm-cov-target, Clippy in CI_CLIPPY_TARGET_DIR and
# the surface suite in target/, so the three builds run beside each other.
CI_CHECK_GROUPS := "fmt=ci-fmt" "toolchain=ci-toolchain" "docs=ci-docs" "gherkin=ci-gherkin" \
	"changelog=ci-changelog" "audit=ci-audit" "deny=ci-deny" "clippy=ci-clippy" \
	"local-tooling=ci-local-tooling"
CI_HAPPY_GROUPS := $(CI_CHECK_GROUPS) \
	"frontend=ci-frontend" "coverage=ci-coverage" "surface-bdd=ci-surface-bdd"
CI_HAPPY_QUICK_GROUPS := $(CI_CHECK_GROUPS) "frontend-lint=ci-frontend-lint"

ci-happy-full: ## Run the blocking CI jobs locally as CI runs them, side by side, no autofix (PARALLEL=0: one at a time; CI_BASE=origin/main)
	@$(MAKE) --no-print-directory clean-stale
	@$(MAKE) --no-print-directory verify-rust-deps
	@$(MAKE) --no-print-directory config-test
	@MAKE="$(MAKE)" PARALLEL=$(PARALLEL) bash scripts/local/parallel.sh "CI" $(CI_HAPPY_GROUPS)
	@secs=$$(( $$(date +%s) - $(LOCAL_STARTED) )); \
	  echo "$(GREEN)✅ CI is happy, in $$((secs / 60))m $$((secs % 60))s.$(NC)"

ci-happy: ci-happy-full ## Alias of ci-happy-full

ci-happy-quick: ## Run the CI format, lint and dependency checks side by side, no tests or frontend build (PARALLEL=0: one at a time)
	@$(MAKE) --no-print-directory clean-stale
	@$(MAKE) --no-print-directory verify-rust-deps VERIFY_CARGO_TOOLS="cargo-audit cargo-deny" VERIFY_LLVM_TOOLS=0
	@MAKE="$(MAKE)" PARALLEL=$(PARALLEL) bash scripts/local/parallel.sh "CI checks" $(CI_HAPPY_QUICK_GROUPS)
	@secs=$$(( $$(date +%s) - $(LOCAL_STARTED) )); \
	  echo "$(GREEN)✅ CI checks are happy, in $$((secs / 60))m $$((secs % 60))s; the tests are left to make ci-happy-full.$(NC)"

# --- Local targets: autofix, for development workflow ---

node-local: ## Run frontend checks locally with autofix (fmt + lint --fix + build + test)
	@$(MAKE) npm-install
	@$(MAKE) npm-lint
	@$(MAKE) npm-build
	@$(MAKE) npm-test
	@echo "$(GREEN)✅ Local frontend checks passed!$(NC)"

rust-local: ## Run Rust checks locally with autofix (fmt + clippy --fix + audit + build + test)
	@$(MAKE) fmt
	@$(MAKE) check
	@$(MAKE) clippy
	@$(MAKE) audit
	@$(MAKE) cargo-build
	@$(MAKE) test
	@echo "$(GREEN)✅ Local Rust checks passed!$(NC)"

# When this make started, for the run's total on local's last line.
LOCAL_STARTED := $(shell date +%s)

# `make local`: clean-stale first, then formatting, alone, since everything
# after it reads the files it rewrites. Then the checks as groups side by side, then the tests
# (scripts/local/parallel.sh; each run's logs and summary in
# tmp/local/<date>_<time>/, tmp/local/latest the newest). The frontend and
# backend groups touch different folders, so nothing writes what another reads;
# `audit` runs `npm audit` in the dashboard folder, so it follows `node-local`'s
# `npm install` in the frontend group. No `make check`: clippy compiles
# everything it would, and more. PARALLEL=0 runs every group one after another,
# for a machine short of memory.
PARALLEL ?= 1
LOCAL_CHECKS := "frontend=node-local audit" "backend=clippy cargo-build"
LOCAL_TESTS := "backend-tests=test"
local: ## Run all local checks with autofix: clean-stale, fmt, then the frontend and backend checks side by side, then the tests (PARALLEL=0: one at a time); ends with the time taken
	@$(MAKE) --no-print-directory clean-stale
	@$(MAKE) fmt
	@MAKE="$(MAKE)" PARALLEL=$(PARALLEL) bash scripts/local/parallel.sh "Checks" $(LOCAL_CHECKS)
	@MAKE="$(MAKE)" PARALLEL=$(PARALLEL) bash scripts/local/parallel.sh "Tests" $(LOCAL_TESTS)
	@secs=$$(( $$(date +%s) - $(LOCAL_STARTED) )); \
	  echo "$(GREEN)✅ All local checks passed in $$((secs / 60))m $$((secs % 60))s.$(NC)"

# Fail if any tracked files were modified by an autofix step.
# Call this after all fmt/fix passes so the error lists all changed files at once.
define check_no_diff
	if ! git --no-pager diff --quiet; then \
		echo "$(RED)❌ Autofix changed files. Stage and commit them, then re-push:$(NC)"; \
		git --no-pager diff --name-only; \
		exit 1; \
	fi
endef

pre-commit-rust: ## Run Rust pre-push checks (fmt + clippy autofix) — fails if any file was changed; tests run in CI
	@echo "$(BLUE)🦀 Running Rust pre-push checks...$(NC)"
	@cargo fmt --all
	@cargo clippy --all-targets --all-features --fix --allow-dirty -- -D warnings
	@$(check_no_diff)
	@echo "$(GREEN)✅ Rust pre-push checks passed!$(NC)"

pre-commit-rust-test: ## Run Rust test suite (pre-push)
	@echo "$(BLUE)🧪 Running Rust tests...$(NC)"
	$(call rust_test,cargo test --no-fail-fast --all-targets --all-features)
	@echo "$(GREEN)✅ Rust tests passed!$(NC)"

pre-commit-node: ## Run Node pre-push checks (fmt + lint autofix) — fails if any file was changed
	@echo "$(BLUE)📦 Running Node pre-push checks...$(NC)"
	@cd $(WWW_DIR) && npm run format --if-present
	@cd $(WWW_DIR) && npm run lint:fix
	@$(check_no_diff)
	@echo "$(GREEN)✅ Node pre-push checks passed!$(NC)"

pre-commit: pre-commit-rust pre-commit-node ## Run all pre-push checks (fmt + autofix) — fails if any file was changed; tests run in CI
	@$(check_no_diff)
	@echo "$(GREEN)✅ Pre-commit checks passed!$(NC)"

# ==============================================================================
# Quick Workflows
# ==============================================================================

dev: www cargo-build ## Build backend and frontend for development
	@echo "$(GREEN)✅ Development build ready!$(NC)"

full-setup: install-deps dev ## Complete project setup from scratch
	@echo "$(GREEN)✅ Full setup completed! Run 'make run-debug' to start Agent Stream.$(NC)"

release: www cargo-release ## Build backend and frontend for release
	@echo "$(GREEN)✅ Release build ready!$(NC)"

# ==============================================================================
# Certificate & Security Commands
# ==============================================================================

generate-cert: ## Generate self-signed TLS certificates
	@echo "$(BLUE)🔐 Generating TLS certificates...$(NC)"
	@./scripts/certs/generate-cert.sh
	@echo "$(GREEN)✅ Certificates generated!$(NC)"

trust-cert: ## Add self-signed cert to system trust store
	@echo "$(BLUE)🔐 Adding certificate to system trust store...$(NC)"
	@./scripts/certs/trust-cert.sh $(CERT_PATH)
	@echo "$(GREEN)✅ Certificate trusted!$(NC)"

# ==============================================================================
# Mediator Commands
# ==============================================================================

mediator: mediator-up

mediator-up: ## Set up and start a local DIDComm mediator (envs/mediator)
	@echo "$(BLUE)📡 Setting up DIDComm mediator...$(NC)"
	@./scripts/mediator/mediator-start.sh
	@echo "$(GREEN)✅ Mediator configured!$(NC)"

mediator-down: ## Stop the local DIDComm mediator
	@echo "$(BLUE)📡 Tearing down DIDComm mediator...$(NC)"
	@./scripts/mediator/mediator-stop.sh
	@echo "$(GREEN)✅ Mediator stopped!$(NC)"

# ==============================================================================
# Storage Commands
# ==============================================================================

clean-info: ## Clear local environment storage
	@echo "$(YELLOW)⚠️ 🧹 This will delete $(INFO). Press Ctrl+C to cancel.$(NC)"
	@sleep 2

clean-local-storage: INFO="local storage"
clean-local-storage: clean-info ## Clear local storage
	@rm -rf envs/local/_storage/* 2>/dev/null || true
	@echo "$(GREEN)✅ Local storage cleared!$(NC)"

clean-envs-local: INFO="environment local files"
clean-envs-local: clean-info ## Clean environment local files
	@rm -rf envs/local 2>/dev/null || true
	@echo "$(GREEN)✅ Environment local files cleaned!$(NC)"

clean-envs: INFO="environment files"
clean-envs: clean-info ## Clean environment files
	@rm -rf envs 2>/dev/null || true
	@echo "$(GREEN)✅ Environment files cleaned!$(NC)"

clean-cargo: INFO="cargo build artifacts"
clean-cargo: clean-info ## Clean cargo build artifacts
	@cargo clean 2>/dev/null || true
	@echo "$(GREEN)✅ Cargo build artifacts cleaned!$(NC)"

# scripts/local/clean-stale.sh says what it prunes and why. A bad setting stops
# it; every other failure is only a warning.
clean-stale: ## Keep the newest incremental cache per crate name and remove the others once untouched for INCREMENTAL_KEEP_HOURS hours (168), and build artifacts for SWEEP_KEEP_DAYS days (7), in target/ and in CARGO_TARGET_DIR too when set, saying what it cleans as it starts, showing its size before and after, the incremental folders it removed and their size, and the time taken; make local and ci-happy-* run it first (SKIP_CLEAN_STALE=1: skip it)
	@SKIP_CLEAN_STALE='$(SKIP_CLEAN_STALE)' INCREMENTAL_KEEP_HOURS='$(INCREMENTAL_KEEP_HOURS)' SWEEP_KEEP_DAYS='$(SWEEP_KEEP_DAYS)' \
		CI_CLIPPY_TARGET_DIR='$(CI_CLIPPY_TARGET_DIR)' bash scripts/local/clean-stale.sh

clean-www: INFO="www artifacts"
clean-www: clean-info ## Clean www artifacts
	@rm -rf $(WWW_DIR)/build 2>/dev/null || true
	@rm -rf $(WWW_DIR)/node_modules 2>/dev/null || true
	@echo "$(GREEN)✅ WWW artifacts cleaned!$(NC)"

clean-artifacts: INFO="artifacts"
clean-artifacts: clean-info clean-cargo clean-www ## Clean all build artifacts (cargo + www)
	@echo "$(GREEN)✅ Artifacts cleaned!$(NC)"

clean-all: INFO="all local files"
clean-all: clean-info clean-artifacts clean-envs ## Clean everything including node_modules
	@echo "$(GREEN)✅ Full clean completed!$(NC)"

# ==============================================================================
# Documentation Commands
# ==============================================================================

docs-list: ## List documentation files
	@echo "$(BLUE)📚 Documentation is in docs/ (Markdown files):$(NC)"
	@ls docs/*.md | sed 's|docs/||'

# ==============================================================================
# Utility Commands
# ==============================================================================

ngrok: ## Start ngrok tunnel (default port 8440)
	@echo "$(BLUE)🔗 Starting ngrok tunnel on port $(or $(PORT),8440)...$(NC)"
	@ngrok http $(or $(PORT),8440)

setup-dynamodb: ## Set up DynamoDB table for configuration storage
	@./scripts/setup-dynamodb.sh

# ==============================================================================
# Testkit Commands (external-mode — drives a running appliance)
# Host selection (all testkit-* targets):
#
#   x=<name>   source envs/local-{name}/instance.env (must exist);
#              h=l → $URL_LOCAL from that file
#              h=p → $URL_PROXY from that file
#
#   no x       h=<url> → use h directly as the appliance URL
#              no h    → TESTKIT_HOST Makefile default (http://localhost:8080)
#
#   Override default: make testkit-smoke TESTKIT_HOST=http://localhost:9100
# ==============================================================================

# Resolve appliance host. Returns empty on error (guarded in every recipe).
define _testkit_host
$(if $(x),$(shell \
  env="envs/local-$(x)/instance.env"; \
  cfg="envs/local-$(x)/config/agent-stream.json"; \
  if [ ! -f "$$env" ]; then \
    echo "ERROR: $$env not found" >&2; \
  elif [ "$(h)" = "p" ]; then \
    . "$$env"; \
    proxy="$$URL_PROXY"; \
    if [ -z "$$proxy" ] && [ -f "$$cfg" ]; then \
      domain=$$(jq -r '.domain // empty' "$$cfg" 2>/dev/null); \
      [ -n "$$domain" ] && proxy="https://$$domain"; \
    fi; \
    echo "$$proxy"; \
  else \
    . "$$env"; echo "$$URL_LOCAL"; \
  fi),$(if $(h),$(h),$(TESTKIT_HOST)))
endef

# Fail early when the resolved host is empty.
define _testkit_guard
@[ -n "$(_HOST)" ] || { echo "$(RED)❌ Cannot resolve host — check x=$(x) has instance.env, h=l|p is set, or pass h=<url>.$(NC)"; exit 1; }
endef

testkit-smoke: ## Smoke test ~1 min: small load, no drills, one round (x=<name> h=p|<url>)
	$(eval _HOST := $(call _testkit_host))
	$(call _testkit_guard)
	@echo "$(BLUE)🧪 Smoke test against $(_HOST)…$(NC)"
	@cd tests/appliance && ./run.sh external -host $(_HOST) -load small -requests 30 -no-cap-drill -no-rejection-drill -no-interactive
	@echo "$(GREEN)✅ Smoke test passed!$(NC)"

testkit: ## Standard integration test: small load + all drills, one round (x=<name> h=p|<url>)
	$(eval _HOST := $(call _testkit_host))
	$(call _testkit_guard)
	@echo "$(BLUE)🧪 Integration test against $(_HOST)…$(NC)"
	@cd tests/appliance && ./run.sh external -host $(_HOST) -load small -no-interactive
	@echo "$(GREEN)✅ Integration test passed!$(NC)"

testkit-full: ## Full integration test: medium load + all drills, interactive loop (x=<name> h=p|<url>)
	$(eval _HOST := $(call _testkit_host))
	$(call _testkit_guard)
	@echo "$(BLUE)🧪 Full integration test against $(_HOST)…$(NC)"
	@cd tests/appliance && ./run.sh external -host $(_HOST) -load medium
	@echo "$(GREEN)✅ Full integration test passed!$(NC)"

testkit-load: ## Load test: large traffic, no drills, one round (x=<name> h=p|<url>)
	$(eval _HOST := $(call _testkit_host))
	$(call _testkit_guard)
	@echo "$(BLUE)🧪 Load test against $(_HOST)…$(NC)"
	@cd tests/appliance && ./run.sh external -host $(_HOST) -load large -no-cap-drill -no-rejection-drill -no-interactive
	@echo "$(GREEN)✅ Load test passed!$(NC)"

# ==============================================================================
# Client Build Commands
# ==============================================================================

CLIENT_DIR := clients/vscode-agent-stream
CLIENT_VERSIONS_DIR := clients/vscode-agent-stream/versions

make-client: ## Build the VS Code extension .vsix and copy it to clients/versions/
	@echo "$(BLUE)📦 Building VS Code extension...$(NC)"
	@cd $(CLIENT_DIR) && npm install --silent
	@cd $(CLIENT_DIR) && npm run package
	@mkdir -p $(CLIENT_VERSIONS_DIR)
	@VERSION=$$(node -p "require('./$(CLIENT_DIR)/package.json').version"); \
	  cp $(CLIENT_DIR)/agent-stream-vscode.vsix $(CLIENT_VERSIONS_DIR)/agent-stream-vscode-$${VERSION}.vsix; \
	  rm -f $(CLIENT_DIR)/agent-stream-vscode.vsix; \
	  echo "$(GREEN)✅ VS Code extension built: $(CLIENT_VERSIONS_DIR)/agent-stream-vscode-$${VERSION}.vsix$(NC)"
