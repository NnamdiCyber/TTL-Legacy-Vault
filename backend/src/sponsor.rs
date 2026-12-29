use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stellar_xdr::curr::{
    AccountId, DecoratedSignature, FeeBumpTransaction, FeeBumpTransactionEnvelope,
    FeeBumpTransactionExt, FeeBumpTransactionInnerTx, Hash, HostFunction, InvokeContractArgs,
    InvokeHostFunctionOp, LedgerEntryData, LedgerKey, LedgerKeyAccount, Limits, Memo, MuxedAccount,
    Operation, OperationBody, Preconditions, PublicKey, ReadXdr, ScAddress, ScSymbol, ScVal,
    SequenceNumber, Signature, SignatureHint, SorobanTransactionData, Transaction,
    TransactionEnvelope, TransactionExt, TransactionSignaturePayload,
    TransactionSignaturePayloadTaggedTransaction, TransactionV1Envelope, Uint256, WriteXdr,
};
use thiserror::Error;

use crate::config::Config;

const VERSION_BYTE_SEED: u8 = 18 << 3; // 'S'
const VERSION_BYTE_CONTRACT: u8 = 2 << 3; // 'C'

#[derive(Debug, Error)]
pub enum SponsorError {
    #[error("fee sponsorship is not configured (SPONSOR_SECRET_KEY / CONTRACT_TTL_VAULT unset)")]
    NotConfigured,
    #[error("invalid transaction XDR: {0}")]
    InvalidXdr(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("transaction not eligible for sponsorship: {0}")]
    NotEligible(String),
    #[error("invalid sponsor or contract key: {0}")]
    InvalidKey(String),
    #[error("Soroban RPC error: {0}")]
    Rpc(String),
}

#[derive(Debug, Deserialize)]
pub struct SponsorRequest {
    pub transaction_xdr: String,
}

#[derive(Debug, Deserialize)]
pub struct RelayCheckInRequest {
    pub vault_id: u64,
    pub signature_hex: String,
    pub authenticator_data_b64: String,
    pub client_data_json_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SponsorResponse {
    pub hash: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnChainVaultSummary {
    pub last_check_in: u64,
    pub check_in_interval: u64,
    pub is_active: bool,
}

pub fn decode_strkey(input: &str, expected_version: u8) -> Result<[u8; 32], SponsorError> {
    let raw = base32_decode(input).map_err(SponsorError::InvalidKey)?;
    if raw.len() != 35 {
        return Err(SponsorError::InvalidKey(format!(
            "expected 35 decoded bytes, got {}",
            raw.len()
        )));
    }
    if raw[0] != expected_version {
        return Err(SponsorError::InvalidKey(format!(
            "unexpected strkey version byte: {}",
            raw[0]
        )));
    }
    let expected_crc = crc16_xmodem(&raw[..33]);
    let actual_crc = u16::from_le_bytes([raw[33], raw[34]]);
    if expected_crc != actual_crc {
        return Err(SponsorError::InvalidKey("invalid strkey checksum".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[1..33]);
    Ok(out)
}

fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut bits: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);

    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return Err(format!("invalid base32 byte: {b}")),
        };
        bits = (bits << 5) | u32::from(val);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn crc16_xmodem(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &b in bytes {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

pub fn build_fee_bump_xdr(
    inner_xdr_b64: &str,
    sponsor_secret_key: &str,
    network_passphrase: &str,
    allowed_contract: Option<&str>,
    max_sponsor_fee_stroops: i64,
) -> Result<String, SponsorError> {
    let seed = decode_strkey(sponsor_secret_key, VERSION_BYTE_SEED)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();

    let allowed_contract_hash = match allowed_contract {
        Some(c) => Some(decode_strkey(c, VERSION_BYTE_CONTRACT)?),
        None => None,
    };

    let envelope = TransactionEnvelope::from_xdr_base64(inner_xdr_b64.trim(), Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;

    let tx_v1 = match envelope {
        TransactionEnvelope::Tx(tx) => tx,
        _ => {
            return Err(SponsorError::NotEligible(
                "only TransactionV1 envelopes can be fee-bumped".into(),
            ))
        }
    };

    if tx_v1.tx.operations.is_empty() {
        return Err(SponsorError::NotEligible(
            "transaction has no operations".into(),
        ));
    }

    for op in tx_v1.tx.operations.iter() {
        match &op.body {
            OperationBody::InvokeHostFunction(invoke) => match &invoke.host_function {
                HostFunction::InvokeContract(args) => {
                    if let Some(expected_hash) = allowed_contract_hash {
                        if args.contract_address != ScAddress::Contract(Hash(expected_hash)) {
                            return Err(SponsorError::NotEligible(
                                "contract address does not match CONTRACT_TTL_VAULT".into(),
                            ));
                        }
                    }
                }
                _ => {
                    return Err(SponsorError::NotEligible(
                        "only InvokeContract host functions are sponsored".into(),
                    ))
                }
            },
            _ => {
                return Err(SponsorError::NotEligible(
                    "only InvokeHostFunction operations are sponsored".into(),
                ))
            }
        }
    }

    let inner_fee = i64::from(tx_v1.tx.fee);
    if inner_fee > max_sponsor_fee_stroops {
        return Err(SponsorError::NotEligible(
            "inner transaction fee exceeds MAX_SPONSOR_FEE_STROOPS".into(),
        ));
    }
    let bump_fee = inner_fee
        .saturating_add(100_000)
        .min(max_sponsor_fee_stroops);

    let fee_bump_tx = FeeBumpTransaction {
        fee_source: MuxedAccount::Ed25519(Uint256(pubkey_bytes)),
        fee: bump_fee,
        inner_tx: FeeBumpTransactionInnerTx::Tx(tx_v1),
        ext: FeeBumpTransactionExt::V0,
    };

    let network_id: [u8; 32] = Sha256::digest(network_passphrase.as_bytes()).into();
    let payload = TransactionSignaturePayload {
        network_id: Hash(network_id),
        tagged_transaction: TransactionSignaturePayloadTaggedTransaction::TxFeeBump(
            fee_bump_tx.clone(),
        ),
    };
    let payload_xdr = payload
        .to_xdr(Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;
    let tx_hash: [u8; 32] = Sha256::digest(&payload_xdr).into();

    let sig = signing_key.sign(&tx_hash);
    let decorated = make_decorated_sig(&pubkey_bytes, sig.to_bytes())?;

    let bump_env = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
        tx: fee_bump_tx,
        signatures: vec![decorated]
            .try_into()
            .map_err(|_| SponsorError::InvalidXdr("signatures vec".into()))?,
    });

    bump_env
        .to_xdr_base64(Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))
}

fn make_decorated_sig(
    pubkey_bytes: &[u8; 32],
    sig_bytes: [u8; 64],
) -> Result<DecoratedSignature, SponsorError> {
    let hint = SignatureHint([
        pubkey_bytes[28],
        pubkey_bytes[29],
        pubkey_bytes[30],
        pubkey_bytes[31],
    ]);
    Ok(DecoratedSignature {
        hint,
        signature: Signature(
            sig_bytes
                .to_vec()
                .try_into()
                .map_err(|_| SponsorError::InvalidXdr("signature length".into()))?,
        ),
    })
}

async fn rpc_call(
    http: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, SponsorError> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let resp = http
        .post(rpc_url)
        .json(&body)
        .send()
        .await
        .map_err(|e| SponsorError::Rpc(e.to_string()))?;

    let status = resp.status();
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| SponsorError::Rpc(e.to_string()))?;

    if !status.is_success() {
        return Err(SponsorError::Rpc(format!("HTTP {status}: {json}")));
    }
    if let Some(err) = json.get("error") {
        return Err(SponsorError::Rpc(err.to_string()));
    }
    json.get("result")
        .cloned()
        .ok_or_else(|| SponsorError::Rpc("missing result in RPC response".into()))
}

async fn fetch_account_seq(
    http: &reqwest::Client,
    rpc_url: &str,
    pubkey: [u8; 32],
) -> Result<i64, SponsorError> {
    let key = LedgerKey::Account(LedgerKeyAccount {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pubkey))),
    });
    let key_b64 = key
        .to_xdr_base64(Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;

    let res = rpc_call(
        http,
        rpc_url,
        "getLedgerEntries",
        serde_json::json!({ "keys": [key_b64] }),
    )
    .await?;

    let entry_xdr = res
        .get("entries")
        .and_then(|e| e.as_array())
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("xdr"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| SponsorError::Rpc("sponsor account not found on-chain".into()))?;

    let data = LedgerEntryData::from_xdr_base64(entry_xdr, Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;
    match data {
        LedgerEntryData::Account(acct) => Ok(acct.seq_num.0),
        _ => Err(SponsorError::Rpc("unexpected ledger entry type".into())),
    }
}

pub async fn relay_passkey_checkin(
    http: &reqwest::Client,
    config: &Config,
    req: &RelayCheckInRequest,
) -> Result<SponsorResponse, SponsorError> {
    let secret = config
        .sponsor_secret_key
        .as_deref()
        .ok_or(SponsorError::NotConfigured)?;
    let contract_id = config
        .contract_ttl_vault
        .as_deref()
        .ok_or(SponsorError::NotConfigured)?;

    let sig_bytes = hex::decode(req.signature_hex.trim())
        .map_err(|e| SponsorError::InvalidInput(format!("invalid signature hex: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(SponsorError::InvalidInput(
            "signature_hex must be 64 bytes".into(),
        ));
    }
    let auth_data = B64
        .decode(req.authenticator_data_b64.trim())
        .map_err(|e| SponsorError::InvalidInput(format!("invalid authenticator_data_b64: {e}")))?;
    let client_data = B64
        .decode(req.client_data_json_b64.trim())
        .map_err(|e| SponsorError::InvalidInput(format!("invalid client_data_json_b64: {e}")))?;

    let seed = decode_strkey(secret, VERSION_BYTE_SEED)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let contract_hash = decode_strkey(contract_id, VERSION_BYTE_CONTRACT)?;

    let seq = fetch_account_seq(http, &config.stellar_rpc_url, pubkey_bytes).await?;

    let invoke = InvokeHostFunctionOp {
        host_function: HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: ScAddress::Contract(Hash(contract_hash)),
            function_name: ScSymbol("check_in_with_passkey".try_into().unwrap()),
            args: vec![
                ScVal::U64(req.vault_id),
                ScVal::Bytes(
                    sig_bytes
                        .try_into()
                        .map_err(|_| SponsorError::InvalidInput("sig bytes".into()))?,
                ),
                ScVal::Bytes(
                    auth_data
                        .try_into()
                        .map_err(|_| SponsorError::InvalidInput("auth data too large".into()))?,
                ),
                ScVal::Bytes(
                    client_data
                        .try_into()
                        .map_err(|_| SponsorError::InvalidInput("client data too large".into()))?,
                ),
            ]
            .try_into()
            .map_err(|_| SponsorError::InvalidXdr("args vec".into()))?,
        }),
        auth: vec![].try_into().unwrap(),
    };

    let unsigned_tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256(pubkey_bytes)),
        fee: 100,
        seq_num: SequenceNumber(seq + 1),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(invoke),
        }]
        .try_into()
        .unwrap(),
        ext: TransactionExt::V0,
    };

    let sim_env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: unsigned_tx.clone(),
        signatures: vec![].try_into().unwrap(),
    });
    let sim_b64 = sim_env
        .to_xdr_base64(Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;

    let sim = rpc_call(
        http,
        &config.stellar_rpc_url,
        "simulateTransaction",
        serde_json::json!({ "transaction": sim_b64 }),
    )
    .await?;

    if let Some(err) = sim.get("error").and_then(|v| v.as_str()) {
        return Err(SponsorError::Rpc(format!("simulation error: {err}")));
    }

    let min_resource_fee: u32 = sim
        .get("minResourceFee")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u32>().ok())
        .or_else(|| {
            sim.get("minResourceFee")
                .and_then(|v| v.as_u64())
                .map(|n| n as u32)
        })
        .unwrap_or(50_000);

    let total_fee = 100u32.saturating_add(min_resource_fee);
    if i64::from(total_fee) > config.max_sponsor_fee_stroops {
        return Err(SponsorError::NotEligible(
            "simulated fee exceeds MAX_SPONSOR_FEE_STROOPS".into(),
        ));
    }

    let tx_data_b64 = sim
        .get("transactionData")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SponsorError::Rpc("missing transactionData in simulation".into()))?;
    let soroban_data = SorobanTransactionData::from_xdr_base64(tx_data_b64, Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;

    let mut final_tx = unsigned_tx;
    final_tx.fee = total_fee;
    final_tx.ext = TransactionExt::V1(soroban_data);

    let network_id: [u8; 32] = Sha256::digest(config.network_passphrase.as_bytes()).into();
    let payload = TransactionSignaturePayload {
        network_id: Hash(network_id),
        tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(final_tx.clone()),
    };
    let payload_xdr = payload
        .to_xdr(Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;
    let tx_hash: [u8; 32] = Sha256::digest(&payload_xdr).into();
    let sig = signing_key.sign(&tx_hash);
    let decorated = make_decorated_sig(&pubkey_bytes, sig.to_bytes())?;

    let signed_env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: final_tx,
        signatures: vec![decorated]
            .try_into()
            .map_err(|_| SponsorError::InvalidXdr("signatures vec".into()))?,
    });
    let signed_b64 = signed_env
        .to_xdr_base64(Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;

    submit_to_soroban_rpc(http, &config.stellar_rpc_url, &signed_b64).await
}

pub async fn fetch_vault_on_chain(
    http: &reqwest::Client,
    rpc_url: &str,
    contract_id: &str,
    _network_passphrase: &str,
    vault_id: u64,
) -> Result<OnChainVaultSummary, SponsorError> {
    let contract_hash = decode_strkey(contract_id, VERSION_BYTE_CONTRACT)?;
    let invoke = InvokeHostFunctionOp {
        host_function: HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: ScAddress::Contract(Hash(contract_hash)),
            function_name: ScSymbol("get_vault".try_into().unwrap()),
            args: vec![ScVal::U64(vault_id)].try_into().unwrap(),
        }),
        auth: vec![].try_into().unwrap(),
    };
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
        fee: 100,
        seq_num: SequenceNumber(1),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(invoke),
        }]
        .try_into()
        .unwrap(),
        ext: TransactionExt::V0,
    };
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: vec![].try_into().unwrap(),
    });
    let sim = rpc_call(
        http,
        rpc_url,
        "simulateTransaction",
        serde_json::json!({
            "transaction": env.to_xdr_base64(Limits::none()).map_err(|e| SponsorError::InvalidXdr(e.to_string()))?
        }),
    )
    .await?;

    let ret_xdr = sim
        .get("results")
        .and_then(|r| r.as_array())
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("xdr"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| SponsorError::Rpc("missing results[0].xdr from get_vault".into()))?;

    let val = ScVal::from_xdr_base64(ret_xdr, Limits::none())
        .map_err(|e| SponsorError::InvalidXdr(e.to_string()))?;

    let map = match val {
        ScVal::Map(Some(m)) => m,
        _ => return Err(SponsorError::Rpc("expected ScVal::Map for Vault".into())),
    };

    let mut last_check_in = None;
    let mut check_in_interval = None;
    let mut is_active = false;

    for entry in map.0.iter() {
        let key = match &entry.key {
            ScVal::Symbol(s) => std::str::from_utf8(s.0.as_slice()).unwrap_or(""),
            _ => continue,
        };
        match key {
            "last_check_in" => {
                if let ScVal::U64(v) = entry.val {
                    last_check_in = Some(v);
                }
            }
            "check_in_interval" => {
                if let ScVal::U64(v) = entry.val {
                    check_in_interval = Some(v);
                }
            }
            "status" => {
                if let ScVal::Vec(Some(v)) = &entry.val {
                    if let Some(ScVal::Symbol(s)) = v.0.first() {
                        is_active = s.0.as_slice() == b"Active";
                    }
                }
            }
            _ => {}
        }
    }

    Ok(OnChainVaultSummary {
        last_check_in: last_check_in
            .ok_or_else(|| SponsorError::Rpc("missing last_check_in".into()))?,
        check_in_interval: check_in_interval
            .ok_or_else(|| SponsorError::Rpc("missing check_in_interval".into()))?,
        is_active,
    })
}

pub async fn submit_to_soroban_rpc(
    http: &reqwest::Client,
    rpc_url: &str,
    tx_xdr_b64: &str,
) -> Result<SponsorResponse, SponsorError> {
    let result = rpc_call(
        http,
        rpc_url,
        "sendTransaction",
        serde_json::json!({ "transaction": tx_xdr_b64 }),
    )
    .await?;

    let hash = result
        .get("hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SponsorError::Rpc("missing hash in RPC response".into()))?
        .to_string();
    let tx_status = result
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("PENDING")
        .to_string();

    Ok(SponsorResponse {
        hash,
        status: tx_status,
    })
}
