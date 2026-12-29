# WASM Size Budget

## Overview

The `ttl_vault` Soroban contract WASM size is monitored in CI to keep deployment costs low, stay well within Stellar mainnet's Soroban upload limits, and ensure the contract remains small and auditable.

## Budget Threshold

**30 KB (30,720 bytes)** — Maximum release WASM size for `ttl_vault`.

## Monitoring

```bash
cargo build --package ttl-vault --target wasm32-unknown-unknown --release
stat -c%s target/wasm32-unknown-unknown/release/ttl_vault.wasm
```

If the size exceeds 30,720 bytes, the CI build fails.
