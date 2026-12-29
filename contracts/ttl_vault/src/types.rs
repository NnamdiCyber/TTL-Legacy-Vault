use soroban_sdk::{contracterror, contracttype, Address, Bytes};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ContractError {
    /// Already initialized.
    AlreadyInitialized = 1,
    /// Not initialized.
    NotInitialized = 2,
    /// Vault not found.
    VaultNotFound = 3,
    /// Owner equals beneficiary.
    InvalidBeneficiary = 4,
    /// Interval below minimum.
    InvalidInterval = 5,
    /// Amount must be positive.
    InvalidAmount = 6,
    /// Insufficient vault balance.
    InsufficientBalance = 7,
    /// Vault already released.
    VaultAlreadyReleased = 8,
    /// Vault check-in expired.
    VaultExpired = 9,
    /// Grace period not elapsed.
    VaultNotReleasable = 10,
    /// Zero balance to release.
    NoBalanceToRelease = 11,
    /// Invalid secp256r1 pubkey.
    InvalidPasskey = 12,
    /// No passkey registered.
    PasskeyNotRegistered = 13,
    /// Invalid WebAuthn payload.
    InvalidWebAuthnPayload = 14,
    /// Arithmetic overflow.
    Overflow = 15,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VaultStatus {
    Active = 0,
    Released = 1,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Vault {
    pub id: u64,
    pub owner: Address,
    pub beneficiary: Address,
    pub token: Address,
    pub balance: i128,
    pub check_in_interval: u64,
    pub last_check_in: u64,
    pub grace_period: u64,
    pub status: VaultStatus,
    pub passkey_pubkey: Option<Bytes>,
    pub passkey_nonce: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultHealth {
    pub vault_id: u64,
    pub status: VaultStatus,
    pub balance: i128,
    pub is_expired: bool,
    pub is_releasable: bool,
    pub seconds_until_expiry: u64,
    pub seconds_until_release: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StorageKey {
    Admin,
    MinCheckInInterval,
    DefaultGracePeriod,
    VaultCount,
    Vault(u64),
    OwnerVaults(Address),
}
