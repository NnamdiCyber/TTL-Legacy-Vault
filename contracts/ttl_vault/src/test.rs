extern crate std;
use super::*;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token, Address, Bytes, BytesN, Env,
};
use std::{format, vec::Vec as StdVec};

fn setup_env() -> (
    Env,
    TtlVaultContractClient<'static>,
    Address,
    Address,
    Address,
    token::Client<'static>,
    token::StellarAssetClient<'static>,
) {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register_contract(None, TtlVaultContract);
    let client = TtlVaultContractClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let owner = Address::generate(&env);
    let beneficiary = Address::generate(&env);

    let token_admin = Address::generate(&env);
    let token_contract = env.register_stellar_asset_contract_v2(token_admin);
    let token_id = token_contract.address();
    let token_client = token::Client::new(&env, &token_id);
    let token_sac = token::StellarAssetClient::new(&env, &token_id);
    token_sac.mint(&owner, &10_000);

    client.initialize(&admin, &60, &300);

    (
        env,
        client,
        admin,
        owner,
        beneficiary,
        token_client,
        token_sac,
    )
}

fn b64url_encode(bytes: &[u8; 32]) -> std::string::String {
    TtlVaultContract::base64url_encode_32(bytes)
        .iter()
        .map(|&b| b as char)
        .collect()
}

fn sign_webauthn_assertion(
    env: &Env,
    signing_key: &SigningKey,
    challenge: &BytesN<32>,
) -> (BytesN<64>, Bytes, Bytes) {
    let challenge_b64 = b64url_encode(&challenge.to_array());
    let client_json_str = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://ttl-vault.example\"}}",
        challenge_b64
    );
    let client_data_json = Bytes::from_slice(env, client_json_str.as_bytes());

    let mut auth_data_arr = [0u8; 37];
    auth_data_arr[32] = 0x05; // UP | UV flags
    let authenticator_data = Bytes::from_slice(env, &auth_data_arr);

    let client_hash: [u8; 32] = Sha256::digest(client_json_str.as_bytes()).into();
    let mut payload = StdVec::with_capacity(37 + 32);
    payload.extend_from_slice(&auth_data_arr);
    payload.extend_from_slice(&client_hash);
    let digest: [u8; 32] = Sha256::digest(&payload).into();

    let sig: Signature = signing_key.sign_prehash(&digest).expect("sign");
    let sig_norm = sig.normalize_s().unwrap_or(sig);
    let sig_bytes: [u8; 64] = sig_norm.to_bytes().into();
    (
        BytesN::from_array(env, &sig_bytes),
        authenticator_data,
        client_data_json,
    )
}

#[test]
fn full_lifecycle_and_permissionless_release() {
    let (env, client, _admin, owner, beneficiary, token_client, _sac) = setup_env();
    let token_id = token_client.address.clone();

    env.ledger().with_mut(|l| l.timestamp = 1_000);
    let vault_id = client.create_vault(&owner, &beneficiary, &token_id, &3_600, &None);
    assert_eq!(vault_id, 1);
    assert_eq!(client.get_vault_count(), 1);

    let new_bal = client.deposit(&vault_id, &2_500);
    assert_eq!(new_bal, 2_500);
    assert_eq!(token_client.balance(&owner), 7_500);
    assert_eq!(token_client.balance(&client.address), 2_500);

    // Check in at t = 2_000 -> deadline becomes 5_600, release_at becomes 5_900.
    env.ledger().with_mut(|l| l.timestamp = 2_000);
    let deadline = client.check_in(&vault_id);
    assert_eq!(deadline, 5_600);

    // At t = 5_700: expired, but still in grace period -> trigger_release must fail.
    env.ledger().with_mut(|l| l.timestamp = 5_700);
    let health = client.get_vault_health(&vault_id);
    assert!(health.is_expired);
    assert!(!health.is_releasable);
    assert_eq!(
        client.try_trigger_release(&vault_id),
        Err(Ok(ContractError::VaultNotReleasable))
    );

    // Deposit after expiry must fail.
    assert_eq!(
        client.try_deposit(&vault_id, &100),
        Err(Ok(ContractError::VaultExpired))
    );

    // At t = 5_900: grace period elapsed -> permissionless release succeeds.
    env.ledger().with_mut(|l| l.timestamp = 5_900);
    let health = client.get_vault_health(&vault_id);
    assert!(health.is_releasable);

    let payout = client.trigger_release(&vault_id);
    assert_eq!(payout, 2_500);
    assert_eq!(token_client.balance(&beneficiary), 2_500);
    assert_eq!(token_client.balance(&client.address), 0);

    let vault = client.get_vault(&vault_id);
    assert_eq!(vault.status, VaultStatus::Released);
    assert_eq!(vault.balance, 0);

    // Second release fails.
    assert_eq!(
        client.try_trigger_release(&vault_id),
        Err(Ok(ContractError::VaultAlreadyReleased))
    );
}

#[test]
fn withdraw_and_update_beneficiary() {
    let (env, client, _admin, owner, beneficiary, token_client, _sac) = setup_env();
    let token_id = token_client.address.clone();

    env.ledger().with_mut(|l| l.timestamp = 1_000);
    let vault_id = client.create_vault(&owner, &beneficiary, &token_id, &600, &None);
    client.deposit(&vault_id, &1_000);

    assert_eq!(
        client.try_withdraw(&vault_id, &1_001),
        Err(Ok(ContractError::InsufficientBalance))
    );

    let rem = client.withdraw(&vault_id, &400);
    assert_eq!(rem, 600);
    assert_eq!(token_client.balance(&owner), 9_400);

    let new_beneficiary = Address::generate(&env);
    client.update_beneficiary(&vault_id, &new_beneficiary);
    assert_eq!(client.get_vault(&vault_id).beneficiary, new_beneficiary);
}

#[test]
fn passkey_webauthn_check_in_and_replay_protection() {
    let (env, client, _admin, owner, beneficiary, token_client, _sac) = setup_env();
    let token_id = token_client.address.clone();

    let signing_key = SigningKey::from_slice(&[7u8; 32]).expect("valid p256 key");
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_encoded_point(false);
    let mut pubkey_arr = [0u8; 65];
    pubkey_arr.copy_from_slice(encoded_point.as_bytes());
    let pubkey = BytesN::from_array(&env, &pubkey_arr);

    env.ledger().with_mut(|l| l.timestamp = 1_000);
    let vault_id = client.create_vault(&owner, &beneficiary, &token_id, &3_600, &Some(pubkey));

    let challenge = client.get_checkin_challenge(&vault_id);
    let (sig, auth_data, client_data) = sign_webauthn_assertion(&env, &signing_key, &challenge);

    env.ledger().with_mut(|l| l.timestamp = 1_500);
    let new_deadline = client.check_in_with_passkey(&vault_id, &sig, &auth_data, &client_data);
    assert_eq!(new_deadline, 5_100);

    let vault = client.get_vault(&vault_id);
    assert_eq!(vault.passkey_nonce, 1);

    // Replaying the exact same assertion must fail because passkey_nonce incremented.
    assert_eq!(
        client.try_check_in_with_passkey(&vault_id, &sig, &auth_data, &client_data),
        Err(Ok(ContractError::InvalidWebAuthnPayload))
    );
}

#[test]
fn validation_errors() {
    let (env, client, _admin, owner, beneficiary, token_client, _sac) = setup_env();
    let token_id = token_client.address.clone();

    assert_eq!(
        client.try_create_vault(&owner, &owner, &token_id, &600, &None),
        Err(Ok(ContractError::InvalidBeneficiary))
    );
    assert_eq!(
        client.try_create_vault(&owner, &beneficiary, &token_id, &10, &None),
        Err(Ok(ContractError::InvalidInterval))
    );

    let bad_pk = BytesN::from_array(&env, &[0x02u8; 65]);
    assert_eq!(
        client.try_create_vault(&owner, &beneficiary, &token_id, &600, &Some(bad_pk)),
        Err(Ok(ContractError::InvalidPasskey))
    );
}
