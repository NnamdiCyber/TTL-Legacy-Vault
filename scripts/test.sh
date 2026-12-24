#!/usr/bin/env bash
set -euo pipefail

echo "Running TTL-Legacy tests..."
cargo test --package ttl-vault --test integration_tests
cargo test --package zk-verifier
echo "All tests passed."
