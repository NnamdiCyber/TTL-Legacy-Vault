use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stellar_xdr::curr::{
    DecoratedSignature, FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
    FeeBumpTransactionInnerTx, Hash, HostFunction, Limits, MuxedAccount, OperationBody, ReadXdr,
    ScAddress, Signature, SignatureHint, TransactionEnvelope, TransactionSignaturePayload,
    TransactionSignaturePayloadTaggedTransaction, Uint256, WriteXdr,
};
use thiserror::Error;

const VERSION_BYTE_SEED: u8 = 18 << 3; // 'S'
const VERSION_BYTE_CONTRACT: u8 = 2 << 3; // 'C'

#[derive(Debug, Error)]
pub enum SponsorError {
    #[error("fee sponsorship is not configured (SPONSOR_SECRET_KEY unset)")]
    NotConfigured,
    #[error("invalid transaction XDR: {0}")]
    InvalidXdr(String),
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

#[derive(Debug, Serialize, Deserialize)]
pub struct SponsorResponse {
    pub hash: String,
    pub status: String,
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
    let sig_bytes = sig.to_bytes();
    let hint = SignatureHint([
        pubkey_bytes[28],
        pubkey_bytes[29],
        pubkey_bytes[30],
        pubkey_bytes[31],
    ]);
    let decorated = DecoratedSignature {
        hint,
        signature: Signature(
            sig_bytes
                .to_vec()
                .try_into()
                .map_err(|_| SponsorError::InvalidXdr("signature length".into()))?,
        ),
    };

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

pub async fn submit_to_soroban_rpc(
    http: &reqwest::Client,
    rpc_url: &str,
    tx_xdr_b64: &str,
) -> Result<SponsorResponse, SponsorError> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "sendTransaction",
        "params": {
            "transaction": tx_xdr_b64
        }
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

    let result = json
        .get("result")
        .ok_or_else(|| SponsorError::Rpc("missing result in RPC response".into()))?;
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
