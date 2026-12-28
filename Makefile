.DEFAULT_GOAL := help

CIRCUITS_DIR := circuits
EMV_DIR      := emv
CIRCUITS     := visa_fdda mastercard_dda mastercard_cda
ANDROID_DIR  ?= /data/local/tmp/zkemv
ANDROID_OUT  := $(EMV_DIR)/target/android

.PHONY: help
help: ## Shows the help menu
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

.PHONY: test-circuits
test-circuits: ## Runs the Noir circuit tests
	cd $(CIRCUITS_DIR) && nargo test --workspace

.PHONY: fixtures
fixtures: ## Regenerates circuit fixtures and test vectors
	cd $(EMV_DIR) && cargo test --release --test fixtures -- --ignored
	cd $(CIRCUITS_DIR) && nargo fmt

.PHONY: test-e2e
test-e2e: ## Tests circuits end-to-end with synthetic tap data
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	cd $(EMV_DIR) && cargo test --release

.PHONY: examples
examples: ## Runs examples
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	cd $(EMV_DIR) && for e in per_verifier per_context bin_attributes; do cargo run --release --example $$e || exit 1; done

.PHONY: circuit-stats
circuit-stats: ## Shows circuit R1CS constraints and witness count
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	@for c in $(CIRCUITS); do \
		out=$$(provekit-cli circuit-stats $(CIRCUITS_DIR)/target/$$c.json 2>&1) || { echo "$$out"; exit 1; }; \
		echo "$$c"; echo "$$out" | grep -E '^TOTAL (CONSTRAINTS|WITNESSES):' | sed 's/^/  /'; \
	done

.PHONY: bench
bench: ## Benchmarks proving with synthetic tap data
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	cd $(EMV_DIR) && cargo criterion

.PHONY: bench-android
bench-android: ## Runs the benchmark inside Android device over `adb`
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	docker build -f Dockerfile.bench-android --output $(ANDROID_OUT) .
	adb shell 'rm -rf $(ANDROID_DIR) && mkdir -p $(ANDROID_DIR)/circuits/target $(ANDROID_DIR)/circuits/fixtures'
	adb push $(ANDROID_OUT)/prove_verify $(ANDROID_DIR)/
	adb push $(CIRCUITS_DIR)/target/*.json $(ANDROID_DIR)/circuits/target/
	adb push $(CIRCUITS_DIR)/fixtures/*.json $(ANDROID_DIR)/circuits/fixtures/
	adb shell 'cd $(ANDROID_DIR) && ZKEMV_CIRCUITS=$(ANDROID_DIR)/circuits ./prove_verify --bench --noplot'

.PHONY: lint
lint: lint-noir lint-rust ## Runs all linters

.PHONY: lint-noir
lint-noir: ## Lints Noir code
	cd $(CIRCUITS_DIR) && nargo check --workspace --deny-warnings

.PHONY: lint-rust
lint-rust: ## Lints Rust code
	! grep -rnE '#!?\[(allow|expect)\(' $(EMV_DIR)/src $(EMV_DIR)/tests $(EMV_DIR)/benches $(EMV_DIR)/examples
	cd $(EMV_DIR) && cargo clippy --all-targets -- -D warnings
	cd $(EMV_DIR) && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

.PHONY: format
format: ## Formats both Noir and Rust code
	cd $(CIRCUITS_DIR) && nargo fmt
	cd $(EMV_DIR) && cargo fmt

.PHONY: format-check
format-check: format-check-noir format-check-rust ## Checks all source format

.PHONY: format-check-noir
format-check-noir: ## Checks Noir source format
	cd $(CIRCUITS_DIR) && nargo fmt --check

.PHONY: format-check-rust
format-check-rust: ## Checks Rust source format
	cd $(EMV_DIR) && cargo fmt --check

.PHONY: clean
clean: ## Removes build artifacts
	rm -rf $(CIRCUITS_DIR)/target $(CIRCUITS_DIR)/artifacts $(EMV_DIR)/target
