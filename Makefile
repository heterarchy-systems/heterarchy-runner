.PHONY: rules fmt check test clippy ci deps doctor extended perf run

RUST_TOOLCHAIN := 1.98.0
CARGO := $(shell rustup which --toolchain $(RUST_TOOLCHAIN) cargo)
RUSTC := $(shell rustup which --toolchain $(RUST_TOOLCHAIN) rustc)
RUSTDOC := $(shell rustup which --toolchain $(RUST_TOOLCHAIN) rustdoc)
RUST_ENV := env RUSTC="$(RUSTC)" RUSTDOC="$(RUSTDOC)"
XTASK := $(RUST_ENV) "$(CARGO)" run --quiet --locked -p xtask --

rules fmt check clippy test ci deps doctor extended perf:
	$(XTASK) $@

run:
	$(RUST_ENV) "$(CARGO)" run --locked -p heterarchy-runner-backend
