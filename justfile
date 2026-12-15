default:
    @just --list

# Format all code
fmt:
    cargo fmt --all

# Type-check everything (libs, bins, tests, benches)
check:
    cargo check --workspace --all-targets

# Lint (warnings are errors)
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# Run the full test suite
test:
    cargo test --workspace

# Full CI gate locally (fmt-check + clippy + test), same as CI
ci:
    cargo xtask ci

# Start the Rust API locally
run:
    cargo run -p directus-api

# Dependency health gate
deny:
    cargo deny check
