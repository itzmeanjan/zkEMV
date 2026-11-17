.DEFAULT_GOAL := help

CIRCUITS_DIR := circuits
EMV_DIR      := emv
CIRCUITS     := visa_fdda mastercard_dda
ANDROID_DIR  ?= /data/local/tmp/zkemv
ANDROID_OUT  := $(EMV_DIR)/target/android
DATA_DIR     := resources/data
APP_DIR      := integrations/zkcard
NATIVE_DIR   := $(APP_DIR)/native
APP_ASSETS   := $(APP_DIR)/assets/generated
APK_DIR      := $(APP_DIR)/build/docker
APP_KEYSTORE          ?= $(APP_DIR)/signing/zkcard.p12
APP_KEYSTORE_PASSWORD ?= $(APP_KEYSTORE).password
SERVER_DIR   := integrations/server
SERVER_PORT  ?= 8080
APP_SIGNING           := --secret id=zkcard_keystore,src=$(APP_KEYSTORE) --secret id=zkcard_keystore_password,src=$(APP_KEYSTORE_PASSWORD)

.PHONY: help
help: ## Shows the help menu
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-22s\033[0m %s\n", $$1, $$2}'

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

.PHONY: app-keys
app-keys: ## Prepares app assets
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	cd $(NATIVE_DIR) && cargo run --locked --release --bin prepare-keys -- ../assets/generated/keys $(foreach c,$(CIRCUITS),$(CURDIR)/$(CIRCUITS_DIR)/target/$(c).json)
	cp $(DATA_DIR)/certificate-authority-public-keys.json $(DATA_DIR)/bin-table.json $(APP_ASSETS)/

.PHONY: app-signing-key
app-signing-key: ## Generates the app's signing key
	@test ! -e $(APP_KEYSTORE) || { echo "$(APP_KEYSTORE) exists; refusing to replace it"; exit 1; }
	umask 077 && mkdir -p $(dir $(APP_KEYSTORE)) && od -An -vtx1 -N32 /dev/urandom | tr -d ' \n' > $(APP_KEYSTORE_PASSWORD) \
		&& keytool -genkeypair -keystore $(APP_KEYSTORE) -storetype PKCS12 -storepass:file $(APP_KEYSTORE_PASSWORD) \
			-alias zkcard -keyalg EC -groupname secp256r1 -validity 10000 -dname CN=zkCard
	keytool -list -keystore $(APP_KEYSTORE) -storepass:file $(APP_KEYSTORE_PASSWORD) -alias zkcard

.PHONY: app-signing-check
app-signing-check:
	@test -f $(APP_KEYSTORE) -a -f $(APP_KEYSTORE_PASSWORD) || { echo "No signing key at $(APP_KEYSTORE): run make app-signing-key, or set APP_KEYSTORE and APP_KEYSTORE_PASSWORD"; exit 1; }

.PHONY: app-debug
app-debug: app-signing-check app-keys ## Builds the app's debug APK in Docker
	docker build -f Dockerfile.zkcard --build-arg BUILD_MODE=debug $(APP_SIGNING) --output $(APK_DIR) .

.PHONY: app-release
app-release: app-signing-check app-keys ## Builds the app's release APK in Docker
	docker build -f Dockerfile.zkcard --build-arg BUILD_MODE=release $(APP_SIGNING) --output $(APK_DIR) .

.PHONY: app-install-debug
app-install-debug: app-debug ## Installs the app's debug APK on device
	adb install -r $(APK_DIR)/app-debug.apk

.PHONY: app-install-release
app-install-release: app-release ## Installs the app's release APK on device
	adb install -r $(APK_DIR)/app-release.apk

.PHONY: test-app-native
test-app-native: ## Tests the app's native library on the host
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	cd $(NATIVE_DIR) && cargo test --locked --release --features self-test

.PHONY: server
server: ## Runs the request server for a phone connected over `adb`
	@test -f $(APP_ASSETS)/keys/visa_fdda.pkv -a -f $(APP_ASSETS)/keys/mastercard_dda.pkv || { echo "No app keys in $(APP_ASSETS)/keys: run make app-keys, then rebuild and install the app"; exit 1; }
	-adb reverse tcp:$(SERVER_PORT) tcp:$(SERVER_PORT)
	cd $(SERVER_DIR) && cargo run --locked --release -- --listen 127.0.0.1:$(SERVER_PORT) \
		--ca-keys $(CURDIR)/$(DATA_DIR)/certificate-authority-public-keys.json --bin-table $(CURDIR)/$(DATA_DIR)/bin-table.json \
		$(foreach c,$(CIRCUITS),--verifying-key $(CURDIR)/$(APP_ASSETS)/keys/$(c).pkv)

.PHONY: test-server
test-server: ## Tests the request server with the mock card
	cd $(CIRCUITS_DIR) && nargo compile --workspace
	cd $(SERVER_DIR) && cargo test --locked --release

.PHONY: lint
lint: lint-noir lint-rust lint-dart ## Runs all linters

.PHONY: lint-noir
lint-noir: ## Lints Noir code
	cd $(CIRCUITS_DIR) && nargo check --workspace --deny-warnings

.PHONY: lint-rust
lint-rust: ## Lints Rust code
	! grep -rnE '#!?\[(allow|expect)\(' $(EMV_DIR)/src $(EMV_DIR)/tests $(EMV_DIR)/benches $(EMV_DIR)/examples
	cd $(EMV_DIR) && cargo clippy --all-targets -- -D warnings
	cd $(EMV_DIR) && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

.PHONY: lint-dart
lint-dart: ## Lints Dart code
	mkdir -p $(APP_ASSETS)/keys
	cd $(APP_DIR) && flutter pub get --enforce-lockfile && flutter analyze --no-pub --fatal-infos

.PHONY: format
format: ## Formats Noir, Rust and Dart code
	cd $(CIRCUITS_DIR) && nargo fmt
	cd $(EMV_DIR) && cargo fmt
	cd $(APP_DIR) && dart format lib

.PHONY: format-check
format-check: format-check-noir format-check-rust format-check-dart ## Checks all source format

.PHONY: format-check-noir
format-check-noir: ## Checks Noir source format
	cd $(CIRCUITS_DIR) && nargo fmt --check

.PHONY: format-check-rust
format-check-rust: ## Checks Rust source format
	cd $(EMV_DIR) && cargo fmt --check

.PHONY: format-check-dart
format-check-dart: ## Checks Dart source format
	cd $(APP_DIR) && dart format --output=none --set-exit-if-changed lib

.PHONY: clean
clean: ## Removes build artifacts
	rm -rf $(CIRCUITS_DIR)/target $(CIRCUITS_DIR)/artifacts $(EMV_DIR)/target $(APP_DIR)/build $(APP_ASSETS) $(NATIVE_DIR)/target
