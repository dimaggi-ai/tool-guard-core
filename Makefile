BIN := bin
EXE := $(if $(filter Windows_NT,$(OS)),.exe,)
TG := $(BIN)/tg$(EXE)
VERSION := $(shell sed -n 's/^version = "\([^"]*\)"/\1/p' crates/tg-cli/Cargo.toml | head -1)
.PHONY: build test lint sdk-test integration policies fuzz benchmark release-check clean

build:
	cargo build --release --locked
	mkdir -p $(BIN)
	cp -f $(addprefix target/release/,$(addsuffix $(EXE),tg tg-hook tg-proxy llm-classify)) $(BIN)/

test: build
	cargo test --locked
	$(MAKE) -C engine test
	python3 -m unittest discover -s scripts

lint:
	cargo fmt --all -- --check
	cargo clippy --locked --workspace --all-targets -- -D warnings
	$(MAKE) -C engine lint
	python3 scripts/check-links.py

sdk-test: build
	python3 -m venv sdk/python/.venv
	cd sdk/python && .venv/bin/python -m pip install -q -e '.[dev]' pyyaml jsonschema
	cd sdk/python && TG_BIN_DIR="$(CURDIR)/$(BIN)" .venv/bin/python -m pytest tests --cov-fail-under=90

integration: build
	python3 crates/tg-proxy/tests/startup.py $(BIN)/tg-proxy$(EXE)
	python3 crates/tg-cli/tests/install.py $(TG) $(BIN)/tg-hook$(EXE)
	python3 crates/tg-cli/tests/commands.py $(TG) $(BIN)/tg-hook$(EXE)
	TG_TEST_BIN="$(CURDIR)/$(TG)" node --test examples/coding-agent-guard/opencode/toolguard.test.mjs

policies: build
	python3 scripts/policies.py $(TG)
	bash scripts/snapshot-policies.sh --check --pending v$(VERSION)
	test -d testdata/policy-compat/v$(VERSION) && diff -qr --exclude=README.md policies testdata/policy-compat/v$(VERSION)

fuzz:
	$(MAKE) -C engine fuzz FUZZ_SECONDS=$(or $(FUZZ_SECONDS),60)

benchmark: build
	$(TG) benchmark

release-check:
	goreleaser check
	python3 scripts/verify-release-transaction.py
	bash scripts/verify-reproducible.sh

clean:
	cargo clean
	$(MAKE) -C engine clean
	rm -rf $(BIN)
