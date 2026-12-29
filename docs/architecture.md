# Architecture Overview

TTL-Legacy Vault is a Passkey-enabled inheritance ("Dead Man's Switch") built on Stellar / Soroban.

## Components

1. **Soroban Smart Contract (`contracts/ttl_vault`)** — `< 30 KB` release WASM:
   - Holds SEP-41 token balances per vault (`Vault(u64)` in persistent storage) with `extend_ttl` maintenance on all reads/writes.
   - Supports owner liveness via either `owner.require_auth()` (`check_in`, compatible with Freighter and Stellar Smart Wallets / `CustomAccountInterface`) or on-chain WebAuthn `secp256r1_verify` (`check_in_with_passkey` with network-bound, nonce-protected challenges and User-Present flag check).
   - Releases funds permissionlessly via `trigger_release(vault_id)` once `now >= last_check_in + check_in_interval + grace_period`.

2. **Frontend (`frontend/`)**:
   - React + TypeScript app wired directly to Soroban RPC (`@stellar/stellar-sdk`) and Freighter (`@stellar/freighter-api`).
   - Browser WebAuthn Passkey registration (`ES256` / `secp256r1` SPKI extraction) and assertion signing (ASN.1 DER to low-S 64-byte `r || s`).

3. **Optional Backend (`backend/`)**:
   - Axum + SQLite service for check-in reminders (`/api/reminders`, polled against Soroban RPC), contract-scoped fee-bump sponsorship (`/api/sponsor`), and walletless Passkey check-in relaying (`/api/relay/checkin`).
