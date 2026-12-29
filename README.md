# TTL-Legacy-Vault — Passkey Inheritance Vault on Stellar

A lean, auditable inheritance ("Dead Man's Switch") smart contract and web app built on Stellar / Soroban.

Owners deposit SEP-41 tokens (XLM SAC, USDC, EURC, etc.) into a personal vault and periodically prove liveness via either their Stellar wallet (`owner.require_auth()`, compatible with Freighter and Stellar Smart Wallets / `CustomAccountInterface`) or a browser WebAuthn **Passkey** (`env.crypto().secp256r1_verify`). If the owner stops checking in and the configured grace period elapses, anyone can permissionlessly call `trigger_release` to transfer the vault balance to the designated beneficiary.

## Architecture

- **[contracts/ttl_vault](contracts/ttl_vault)**: Lean Soroban smart contract (< 30 KB release WASM) with:
  - `initialize(admin, min_check_in_interval, default_grace_period)`
  - `create_vault(owner, beneficiary, token, check_in_interval, passkey_pubkey)`
  - `deposit(vault_id, amount)` / `withdraw(vault_id, amount)` (SEP-41 token transfers, Checks-Effects-Interactions)
  - `check_in(vault_id)` (Stellar account / Smart Wallet `require_auth()`)
  - `get_checkin_challenge(vault_id)` & `check_in_with_passkey(vault_id, signature, authenticator_data, client_data_json)` (on-chain `secp256r1_verify` with network-bound, nonce-protected WebAuthn challenges)
  - `register_passkey(vault_id, passkey_pubkey)` & `update_beneficiary(vault_id, new_beneficiary)`
  - `trigger_release(vault_id)` (permissionless payout once `now >= last_check_in + check_in_interval + grace_period`)
  - `get_vault`, `get_owner_vaults`
- **[frontend](frontend)**: React + TypeScript app wired directly to Soroban RPC (`@stellar/stellar-sdk`) with Freighter (`@stellar/freighter-api`) and browser WebAuthn Passkeys (`secp256r1` SPKI extraction & low-S DER normalization).
- **[backend](backend)**: Optional Axum service providing:
  - Check-in reminder preferences stored in SQLite (`/api/reminders`)
  - Real Stellar Fee-Bump sponsorship (`/api/sponsor`) restricted to `InvokeContract` calls targeting `CONTRACT_TTL_VAULT`

## Quick Start

### Build & Test Contract + Backend

```bash
# Build release WASM (< 30 KB)
cargo build --package ttl-vault --target wasm32v1-none --release
stat -c%s target/wasm32v1-none/release/ttl_vault.wasm

# Run contract and backend tests
cargo test --workspace
cargo clippy --workspace -- -D warnings
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Configure `VITE_CONTRACT_TTL_VAULT` (or paste your deployed `C...` contract ID in the UI) and optionally `VITE_BACKEND_URL` (default `http://localhost:3000`).

### Deploy to Testnet / Mainnet

Live Testnet Contract ID: `CA27ZIVGMI4QXSAN4GKH5CN6JKHXIVCCNLX6KWQKFZVNLPDNZBEIY2JB`

```bash
# Testnet
./scripts/deploy_testnet.sh

# Mainnet (requires STELLAR_MAINNET_RPC_URL)
./scripts/deploy_mainnet.sh
```

After deploying, initialize the contract once:

```bash
stellar contract invoke \
  --id <CONTRACT_ID> \
  --source deployer \
  --network testnet \
  -- initialize \
  --admin <ADMIN_ADDRESS> \
  --min_check_in_interval 60 \
  --default_grace_period 86400
```
