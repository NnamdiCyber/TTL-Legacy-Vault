#!/usr/bin/env bash
set -euo pipefail

# Load environment variables from .env if it exists
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

# Audit required environment variables
# Note: build.sh itself doesn't strictly need these for compilation, but we check them
# because they are essential for the overall TTL-Legacy setup as per README.
REQUIRED_VARS=("STELLAR_NETWORK" "STELLAR_RPC_URL" "REMINDER_EMAIL_API_KEY" "REMINDER_SMS_API_KEY")

for var in "${REQUIRED_VARS[@]}"; do
  if [ -z "${!var:-}" ]; then
    echo "Warning: Required environment variable '$var' is not set. Check your .env file."
  fi
done

echo "Building TTL-Legacy contract..."
cargo build --target wasm32-unknown-unknown --release --manifest-path contracts/ttl_vault/Cargo.toml
echo "Build complete."
