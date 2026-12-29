use crate::config::Config;
use crate::db::init_pool;
use crate::sponsor::{build_fee_bump_xdr, decode_strkey};
use crate::{build_router, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use stellar_xdr::curr::{
    Hash, HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo, MuxedAccount,
    Operation, OperationBody, Preconditions, ReadXdr, ScAddress, ScSymbol, SequenceNumber,
    Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, WriteXdr,
};
use tower::ServiceExt;

fn encode_strkey(version: u8, payload: &[u8; 32]) -> String {
    let mut raw = [0u8; 35];
    raw[0] = version;
    raw[1..33].copy_from_slice(payload);
    let mut crc: u16 = 0;
    for &b in &raw[..33] {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    let le = crc.to_le_bytes();
    raw[33] = le[0];
    raw[34] = le[1];

    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(56);
    let mut bits: u32 = 0;
    let mut bit_count: u8 = 0;
    for &b in &raw {
        bits = (bits << 8) | u32::from(b);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            out.push(ALPHABET[((bits >> bit_count) & 0x1f) as usize] as char);
        }
    }
    out
}

fn make_invoke_tx_b64(contract_hash: [u8; 32]) -> String {
    let invoke = InvokeHostFunctionOp {
        host_function: HostFunction::InvokeContract(InvokeContractArgs {
            contract_address: ScAddress::Contract(Hash(contract_hash)),
            function_name: ScSymbol("check_in".try_into().unwrap()),
            args: vec![].try_into().unwrap(),
        }),
        auth: vec![].try_into().unwrap(),
    };
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256([1u8; 32])),
        fee: 1_000,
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
    env.to_xdr_base64(Limits::none()).unwrap()
}

#[test]
fn strkey_roundtrip_and_fee_bump_build() {
    let seed = [9u8; 32];
    let contract = [4u8; 32];
    let sponsor_s = encode_strkey(18 << 3, &seed);
    let contract_c = encode_strkey(2 << 3, &contract);

    assert_eq!(decode_strkey(&sponsor_s, 18 << 3).unwrap(), seed);
    assert_eq!(decode_strkey(&contract_c, 2 << 3).unwrap(), contract);

    let inner_b64 = make_invoke_tx_b64(contract);
    let bump_b64 = build_fee_bump_xdr(
        &inner_b64,
        &sponsor_s,
        "Test SDF Network ; September 2015",
        Some(&contract_c),
        1_000_000,
    )
    .expect("fee bump should build");

    let decoded = TransactionEnvelope::from_xdr_base64(&bump_b64, Limits::none()).unwrap();
    match decoded {
        TransactionEnvelope::TxFeeBump(fb) => {
            assert_eq!(fb.signatures.len(), 1);
            assert_eq!(fb.tx.fee, 101_000);
        }
        _ => panic!("expected TxFeeBump"),
    }

    // Rejects invocation targeting a different contract.
    let other_c = encode_strkey(2 << 3, &[5u8; 32]);
    let err = build_fee_bump_xdr(
        &inner_b64,
        &sponsor_s,
        "Test SDF Network ; September 2015",
        Some(&other_c),
        1_000_000,
    )
    .unwrap_err();
    assert!(err.to_string().contains("CONTRACT_TTL_VAULT"));
}

#[tokio::test]
async fn reminders_crud_and_sponsor_rpc() {
    let mut server = mockito::Server::new_async().await;
    let rpc_mock = server
        .mock("POST", "/")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"jsonrpc":"2.0","id":1,"result":{"hash":"abc123","status":"PENDING"}}"#)
        .create_async()
        .await;

    let sponsor_s = encode_strkey(18 << 3, &[3u8; 32]);
    let contract_hash = [8u8; 32];
    let contract_c = encode_strkey(2 << 3, &contract_hash);

    let db = init_pool("sqlite::memory:").await.unwrap();
    let config = Config {
        port: 0,
        database_url: "sqlite::memory:".into(),
        stellar_rpc_url: server.url(),
        network_passphrase: "Test SDF Network ; September 2015".into(),
        contract_ttl_vault: Some(contract_c),
        sponsor_secret_key: Some(sponsor_s),
        max_sponsor_fee_stroops: 1_000_000,
        cors_allowed_origins: vec!["http://localhost:5173".into()],
    };
    let app = build_router(AppState {
        db,
        config,
        http: reqwest::Client::new(),
    });

    // 1. Upsert reminder
    let req = Request::builder()
        .method("POST")
        .uri("/api/reminders")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"vault_id":1,"email":"owner@example.com","notify_before_secs":3600}"#,
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Get reminder
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/reminders/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Sponsor transaction
    let inner_b64 = make_invoke_tx_b64(contract_hash);
    let body = serde_json::json!({ "transaction_xdr": inner_b64 }).to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sponsor")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    rpc_mock.assert_async().await;

    // 4. Delete reminder
    let resp = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/reminders/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}
