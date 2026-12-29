use soroban_sdk::{contracterror, contracttype, Address, Bytes};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ContractError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    VaultNotFound = 3,
    InvalidBeneficiary = 4,
    InvalidInterval = 5,
    InvalidAmount = 6,
    InsufficientBalance = 7,
    VaultAlreadyReleased = 8,
    VaultExpired = 9,
    VaultNotReleasable = 10,
    NoBalanceToRelease = 11,
    InvalidPasskey = 12,
    PasskeyNotRegistered = 13,
    InvalidWebAuthnPayload = 14,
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
