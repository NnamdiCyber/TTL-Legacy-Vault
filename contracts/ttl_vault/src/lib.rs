#![no_std]

mod types;

pub use types::{ContractError, StorageKey, Vault, VaultHealth, VaultStatus};

use soroban_sdk::{contract, contractimpl, symbol_short, token, Address, Bytes, BytesN, Env, Vec};

const INSTANCE_TTL_THRESHOLD: u32 = 17_280; // ~1 day
const INSTANCE_TTL_EXTEND: u32 = 518_400; // ~30 days
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280; // ~1 day
const PERSISTENT_TTL_EXTEND: u32 = 3_110_400; // ~180 days

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[contract]
pub struct TtlVaultContract;

#[contractimpl]
impl TtlVaultContract {
    /// Initialize the contract with an admin, minimum check-in interval, and default grace period (in seconds).
    pub fn initialize(
        env: Env,
        admin: Address,
        min_check_in_interval: u64,
        default_grace_period: u64,
    ) -> Result<(), ContractError> {
        if env.storage().instance().has(&StorageKey::Admin) {
            return Err(ContractError::AlreadyInitialized);
        }
        if min_check_in_interval == 0 {
            return Err(ContractError::InvalidInterval);
        }
        admin.require_auth();

        env.storage().instance().set(&StorageKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&StorageKey::MinCheckInInterval, &min_check_in_interval);
        env.storage()
            .instance()
            .set(&StorageKey::DefaultGracePeriod, &default_grace_period);
        env.storage().instance().set(&StorageKey::VaultCount, &0u64);
        Self::extend_instance_ttl(&env);
        Ok(())
    }

    /// Create a new inheritance vault.
    ///
    /// `owner.require_auth()` supports both standard Stellar accounts and
    /// Soroban Smart Wallets (`CustomAccountInterface` / Passkey Kit).
    /// An optional 65-byte uncompressed SEC-1 secp256r1 public key (`0x04 || x || y`)
    /// can be attached for direct browser WebAuthn check-ins.
    pub fn create_vault(
        env: Env,
        owner: Address,
        beneficiary: Address,
        token: Address,
        check_in_interval: u64,
        passkey_pubkey: Option<BytesN<65>>,
    ) -> Result<u64, ContractError> {
        Self::require_initialized(&env)?;
        owner.require_auth();

        if owner == beneficiary {
            return Err(ContractError::InvalidBeneficiary);
        }

        let min_interval: u64 = env
            .storage()
            .instance()
            .get(&StorageKey::MinCheckInInterval)
            .ok_or(ContractError::NotInitialized)?;
        if check_in_interval < min_interval {
            return Err(ContractError::InvalidInterval);
        }

        if let Some(ref pk) = passkey_pubkey {
            Self::validate_passkey_format(pk)?;
        }

        let grace_period: u64 = env
            .storage()
            .instance()
            .get(&StorageKey::DefaultGracePeriod)
            .ok_or(ContractError::NotInitialized)?;

        let count: u64 = env
            .storage()
            .instance()
            .get(&StorageKey::VaultCount)
            .unwrap_or(0);
        let vault_id = count.checked_add(1).ok_or(ContractError::Overflow)?;
        env.storage()
            .instance()
            .set(&StorageKey::VaultCount, &vault_id);

        let now = env.ledger().timestamp();
        let vault = Vault {
            id: vault_id,
            owner: owner.clone(),
            beneficiary: beneficiary.clone(),
            token,
            balance: 0,
            check_in_interval,
            last_check_in: now,
            grace_period,
            status: VaultStatus::Active,
            passkey_pubkey: passkey_pubkey.map(|pk| Bytes::from_array(&env, &pk.to_array())),
            passkey_nonce: 0,
        };

        Self::save_vault(&env, &vault);
        Self::add_index(&env, StorageKey::OwnerVaults(owner.clone()), vault_id);
        Self::extend_instance_ttl(&env);

        env.events().publish(
            (symbol_short!("vault"), symbol_short!("created")),
            (vault_id, owner, beneficiary, check_in_interval),
        );

        Ok(vault_id)
    }

    /// Deposit SEP-41 tokens into an active, non-expired vault.
    pub fn deposit(env: Env, vault_id: u64, amount: i128) -> Result<i128, ContractError> {
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }

        let mut vault = Self::load_vault(&env, vault_id)?;
        vault.owner.require_auth();

        if vault.status != VaultStatus::Active {
            return Err(ContractError::VaultAlreadyReleased);
        }

        let now = env.ledger().timestamp();
        let expiry = vault
            .last_check_in
            .checked_add(vault.check_in_interval)
            .ok_or(ContractError::Overflow)?;
        if now >= expiry {
            return Err(ContractError::VaultExpired);
        }

        let client = token::Client::new(&env, &vault.token);
        client.transfer(&vault.owner, &env.current_contract_address(), &amount);

        vault.balance = vault
            .balance
            .checked_add(amount)
            .ok_or(ContractError::Overflow)?;
        Self::save_vault(&env, &vault);
        Self::extend_instance_ttl(&env);

        env.events().publish(
            (symbol_short!("vault"), symbol_short!("deposit")),
            (vault_id, amount, vault.balance),
        );

        Ok(vault.balance)
    }

    /// Withdraw SEP-41 tokens from an active vault back to the owner.
    pub fn withdraw(env: Env, vault_id: u64, amount: i128) -> Result<i128, ContractError> {
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }

        let mut vault = Self::load_vault(&env, vault_id)?;
        vault.owner.require_auth();

        if vault.status != VaultStatus::Active {
            return Err(ContractError::VaultAlreadyReleased);
        }
        if amount > vault.balance {
            return Err(ContractError::InsufficientBalance);
        }

        // Checks-Effects-Interactions: update state before external token transfer.
        vault.balance -= amount;
        Self::save_vault(&env, &vault);

        let client = token::Client::new(&env, &vault.token);
        client.transfer(&env.current_contract_address(), &vault.owner, &amount);

        Self::extend_instance_ttl(&env);

        env.events().publish(
            (symbol_short!("vault"), symbol_short!("withdraw")),
            (vault_id, amount, vault.balance),
        );

        Ok(vault.balance)
    }

    /// Owner check-in via Stellar account or Smart Wallet (`CustomAccountInterface`).
    pub fn check_in(env: Env, vault_id: u64) -> Result<u64, ContractError> {
        let mut vault = Self::load_vault(&env, vault_id)?;
        vault.owner.require_auth();

        if vault.status != VaultStatus::Active {
            return Err(ContractError::VaultAlreadyReleased);
        }

        let now = env.ledger().timestamp();
        vault.last_check_in = now;
        Self::save_vault(&env, &vault);
        Self::extend_instance_ttl(&env);

        let new_deadline = now
            .checked_add(vault.check_in_interval)
            .ok_or(ContractError::Overflow)?;

        env.events().publish(
            (symbol_short!("vault"), symbol_short!("checkin")),
            (vault_id, now, new_deadline),
        );

        Ok(new_deadline)
    }

    /// Compute the deterministic 32-byte WebAuthn challenge for the vault's current nonce.
    pub fn get_checkin_challenge(env: Env, vault_id: u64) -> Result<BytesN<32>, ContractError> {
        let vault = Self::load_vault(&env, vault_id)?;
        Ok(Self::compute_checkin_challenge(
            &env,
            vault_id,
            vault.passkey_nonce,
        ))
    }

    /// Check in using a browser WebAuthn / Passkey secp256r1 assertion.
    ///
    /// Anyone (e.g., a fee-bump relayer or the owner's session) can submit the
    /// signed WebAuthn assertion; authenticity is enforced on-chain via
    /// `env.crypto().secp256r1_verify` and replay-protected via `passkey_nonce`.
    pub fn check_in_with_passkey(
        env: Env,
        vault_id: u64,
        signature: BytesN<64>,
        authenticator_data: Bytes,
        client_data_json: Bytes,
    ) -> Result<u64, ContractError> {
        let mut vault = Self::load_vault(&env, vault_id)?;
        if vault.status != VaultStatus::Active {
            return Err(ContractError::VaultAlreadyReleased);
        }

        let pubkey_bytes = vault
            .passkey_pubkey
            .clone()
            .ok_or(ContractError::PasskeyNotRegistered)?;
        if pubkey_bytes.len() != 65 {
            return Err(ContractError::InvalidPasskey);
        }
        let mut pk_arr = [0u8; 65];
        pubkey_bytes.copy_into_slice(&mut pk_arr);
        let pubkey = BytesN::from_array(&env, &pk_arr);

        if authenticator_data.len() < 37 || client_data_json.is_empty() {
            return Err(ContractError::InvalidWebAuthnPayload);
        }

        let challenge = Self::compute_checkin_challenge(&env, vault_id, vault.passkey_nonce);
        let challenge_b64 = Self::base64url_encode_32(&challenge.to_array());

        if !Self::bytes_contains(&client_data_json, b"\"type\":\"webauthn.get\"")
            || !Self::contains_challenge(&client_data_json, &challenge_b64)
        {
            return Err(ContractError::InvalidWebAuthnPayload);
        }

        let client_data_hash: BytesN<32> = env.crypto().sha256(&client_data_json).into();
        let mut signed_payload = authenticator_data;
        signed_payload.extend_from_array(&client_data_hash.to_array());
        let digest = env.crypto().sha256(&signed_payload);

        // Panics if the secp256r1 signature is invalid.
        env.crypto().secp256r1_verify(&pubkey, &digest, &signature);

        let now = env.ledger().timestamp();
        vault.last_check_in = now;
        vault.passkey_nonce = vault
            .passkey_nonce
            .checked_add(1)
            .ok_or(ContractError::Overflow)?;
        Self::save_vault(&env, &vault);
        Self::extend_instance_ttl(&env);

        let new_deadline = now
            .checked_add(vault.check_in_interval)
            .ok_or(ContractError::Overflow)?;

        env.events().publish(
            (symbol_short!("vault"), symbol_short!("checkin")),
            (vault_id, now, new_deadline),
        );

        Ok(new_deadline)
    }

    /// Register or rotate the vault's 65-byte uncompressed secp256r1 Passkey public key.
    pub fn register_passkey(
        env: Env,
        vault_id: u64,
        passkey_pubkey: BytesN<65>,
    ) -> Result<(), ContractError> {
        let mut vault = Self::load_vault(&env, vault_id)?;
        vault.owner.require_auth();

        if vault.status != VaultStatus::Active {
            return Err(ContractError::VaultAlreadyReleased);
        }

        Self::validate_passkey_format(&passkey_pubkey)?;
        vault.passkey_pubkey = Some(Bytes::from_array(&env, &passkey_pubkey.to_array()));
        vault.passkey_nonce = vault
            .passkey_nonce
            .checked_add(1)
            .ok_or(ContractError::Overflow)?;
        Self::save_vault(&env, &vault);
        Self::extend_instance_ttl(&env);

        Ok(())
    }

    /// Update the vault beneficiary.
    pub fn update_beneficiary(
        env: Env,
        vault_id: u64,
        new_beneficiary: Address,
    ) -> Result<(), ContractError> {
        let mut vault = Self::load_vault(&env, vault_id)?;
        vault.owner.require_auth();

        if vault.status != VaultStatus::Active {
            return Err(ContractError::VaultAlreadyReleased);
        }
        if new_beneficiary == vault.owner {
            return Err(ContractError::InvalidBeneficiary);
        }

        vault.beneficiary = new_beneficiary;
        Self::save_vault(&env, &vault);
        Self::extend_instance_ttl(&env);

        Ok(())
    }

    /// Permissionlessly release vault funds to the beneficiary once
    /// `now >= last_check_in + check_in_interval + grace_period`.
    pub fn trigger_release(env: Env, vault_id: u64) -> Result<i128, ContractError> {
        let mut vault = Self::load_vault(&env, vault_id)?;
        if vault.status != VaultStatus::Active {
            return Err(ContractError::VaultAlreadyReleased);
        }
        if vault.balance <= 0 {
            return Err(ContractError::NoBalanceToRelease);
        }

        let release_at = vault
            .last_check_in
            .checked_add(vault.check_in_interval)
            .and_then(|t| t.checked_add(vault.grace_period))
            .ok_or(ContractError::Overflow)?;

        let now = env.ledger().timestamp();
        if now < release_at {
            return Err(ContractError::VaultNotReleasable);
        }

        let payout = vault.balance;
        vault.balance = 0;
        vault.status = VaultStatus::Released;
        Self::save_vault(&env, &vault);

        let client = token::Client::new(&env, &vault.token);
        client.transfer(&env.current_contract_address(), &vault.beneficiary, &payout);

        Self::extend_instance_ttl(&env);

        env.events().publish(
            (symbol_short!("vault"), symbol_short!("released")),
            (vault_id, vault.beneficiary, payout),
        );

        Ok(payout)
    }

    /// Read full vault state.
    pub fn get_vault(env: Env, vault_id: u64) -> Result<Vault, ContractError> {
        Self::load_vault(&env, vault_id)
    }

    /// Read computed health/expiry/releasability summary for a vault.
    pub fn get_vault_health(env: Env, vault_id: u64) -> Result<VaultHealth, ContractError> {
        let vault = Self::load_vault(&env, vault_id)?;
        let now = env.ledger().timestamp();

        let expiry_at = vault
            .last_check_in
            .checked_add(vault.check_in_interval)
            .ok_or(ContractError::Overflow)?;
        let release_at = expiry_at
            .checked_add(vault.grace_period)
            .ok_or(ContractError::Overflow)?;

        let is_expired = vault.status == VaultStatus::Active && now >= expiry_at;
        let is_releasable =
            vault.status == VaultStatus::Active && now >= release_at && vault.balance > 0;

        Ok(VaultHealth {
            vault_id,
            status: vault.status,
            balance: vault.balance,
            is_expired,
            is_releasable,
            seconds_until_expiry: expiry_at.saturating_sub(now),
            seconds_until_release: release_at.saturating_sub(now),
        })
    }

    /// List vault IDs owned by `owner`.
    pub fn get_owner_vaults(env: Env, owner: Address) -> Vec<u64> {
        let key = StorageKey::OwnerVaults(owner);
        let list: Vec<u64> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| Vec::new(&env));
        if env.storage().persistent().has(&key) {
            env.storage().persistent().extend_ttl(
                &key,
                PERSISTENT_TTL_THRESHOLD,
                PERSISTENT_TTL_EXTEND,
            );
        }
        list
    }

    /// Return total number of created vaults.
    pub fn get_vault_count(env: Env) -> u64 {
        env.storage()
            .instance()
            .get(&StorageKey::VaultCount)
            .unwrap_or(0)
    }

    // ── Internal Helpers ──────────────────────────────────────────────────────

    fn require_initialized(env: &Env) -> Result<(), ContractError> {
        if !env.storage().instance().has(&StorageKey::Admin) {
            return Err(ContractError::NotInitialized);
        }
        Ok(())
    }

    fn validate_passkey_format(pubkey: &BytesN<65>) -> Result<(), ContractError> {
        if pubkey.get(0) != Some(0x04) {
            return Err(ContractError::InvalidPasskey);
        }
        Ok(())
    }

    fn load_vault(env: &Env, vault_id: u64) -> Result<Vault, ContractError> {
        let key = StorageKey::Vault(vault_id);
        let vault = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(ContractError::VaultNotFound)?;
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND,
        );
        Ok(vault)
    }

    fn save_vault(env: &Env, vault: &Vault) {
        let key = StorageKey::Vault(vault.id);
        env.storage().persistent().set(&key, vault);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND,
        );
    }

    fn extend_instance_ttl(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
    }

    fn add_index(env: &Env, key: StorageKey, vault_id: u64) {
        let mut ids: Vec<u64> = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| Vec::new(env));
        ids.push_back(vault_id);
        env.storage().persistent().set(&key, &ids);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND,
        );
    }

    fn compute_checkin_challenge(env: &Env, vault_id: u64, nonce: u64) -> BytesN<32> {
        let mut data = Bytes::from_slice(env, b"ttl_vault:checkin:");
        data.extend_from_array(&env.ledger().network_id().to_array());
        data.extend_from_array(&vault_id.to_be_bytes());
        data.extend_from_array(&nonce.to_be_bytes());
        env.crypto().sha256(&data).into()
    }

    fn base64url_encode_32(input: &[u8; 32]) -> [u8; 43] {
        let mut out = [0u8; 43];
        let mut i = 0usize;
        let mut j = 0usize;
        while i + 3 <= 32 {
            let b0 = input[i] as usize;
            let b1 = input[i + 1] as usize;
            let b2 = input[i + 2] as usize;
            out[j] = B64URL_ALPHABET[b0 >> 2];
            out[j + 1] = B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
            out[j + 2] = B64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
            out[j + 3] = B64URL_ALPHABET[b2 & 0x3f];
            i += 3;
            j += 4;
        }
        // Remaining 2 bytes (32 % 3 == 2) -> 3 base64url chars (no '=' padding).
        let b0 = input[30] as usize;
        let b1 = input[31] as usize;
        out[40] = B64URL_ALPHABET[b0 >> 2];
        out[41] = B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
        out[42] = B64URL_ALPHABET[(b1 & 0x0f) << 2];
        out
    }

    fn bytes_contains(haystack: &Bytes, needle: &[u8]) -> bool {
        let h_len = haystack.len() as usize;
        let n_len = needle.len();
        if n_len == 0 || h_len < n_len {
            return false;
        }
        for start in 0..=(h_len - n_len) {
            let mut matched = true;
            for (offset, &byte) in needle.iter().enumerate() {
                if haystack.get((start + offset) as u32) != Some(byte) {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
        false
    }

    fn contains_challenge(client_data_json: &Bytes, challenge_b64: &[u8; 43]) -> bool {
        let mut needle = [0u8; 57]; // `"challenge":"` (13) + 43 + `"` (1)
        needle[..13].copy_from_slice(b"\"challenge\":\"");
        needle[13..56].copy_from_slice(challenge_b64);
        needle[56] = b'"';
        Self::bytes_contains(client_data_json, &needle)
    }
}

#[cfg(test)]
mod test;
