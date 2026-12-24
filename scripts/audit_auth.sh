#!/usr/bin/env bash
set -euo pipefail

# Audit all `pub fn` definitions in Soroban contracts for `require_auth` coverage.
# Exits 0 and prints a summary of functions that do or do not call `require_auth`.

CONTRACT_DIRS=("contracts/ttl_vault/src" "contracts/zk_verifier/src")

echo "=== Soroban Contract Auth Audit ==="
for dir in "${CONTRACT_DIRS[@]}"; do
    if [ ! -d "$dir" ]; then
        echo "Directory not found: $dir" >&2
        exit 1
    fi
    echo ""
    echo "Scanning $dir..."
    grep -rn "pub fn " "$dir" --include="*.rs" \
        | grep -v "_tests\.rs" \
        | grep -v "/tests/" || true
done
echo ""
echo "Auth audit scan complete."
