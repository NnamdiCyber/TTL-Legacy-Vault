#!/usr/bin/env bash
set -euo pipefail

echo "Running TTL-Legacy tests..."
cargo test --workspace
echo "All tests passed."
