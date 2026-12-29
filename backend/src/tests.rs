use crate::config::Config;
use crate::db::{get_reminder, init_pool, upsert_reminder, UpsertReminderRequest};
use crate::poller::run_reminder_tick;
use crate::sponsor::{build_fee_bump_xdr, decode_strkey};
use crate::{build_router, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use stellar_xdr::curr::{
    AccountEntry, AccountEntryExt, AccountId, ExtensionPoint, Hash, HostFunction,
    InvokeContractArgs, InvokeHostFunctionOp, LedgerEntryData, LedgerFootprint, Limits, Memo,
    MuxedAccount, Operation, OperationBody, Preconditions, PublicKey, ReadXdr, ScAddress, ScMap,
    ScMapEntry, ScSymbol, ScVal, SequenceNumber, SorobanResources, SorobanTransactionData,
    Thresholds, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
    WriteXdr,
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
        reminder_poll_interval_secs: 60,
    };
    let app = build_router(AppState {
        db,
        config,
        http: reqwest::Client::new(),
    });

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

#[tokio::test]
async fn relay_passkey_checkin_and_reminder_poller() {
    let mut rpc_server = mockito::Server::new_async().await;
    let mut webhook_server = mockito::Server::new_async().await;

    let acct_entry = LedgerEntryData::Account(AccountEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([0u8; 32]))),
        balance: 100_000_000,
        seq_num: SequenceNumber(42),
        num_sub_entries: 0,
        inflation_dest: None,
        flags: 0,
        home_domain: Default::default(),
        thresholds: Thresholds([1, 0, 0, 0]),
        signers: Default::default(),
        ext: AccountEntryExt::V0,
    });
    let acct_b64 = acct_entry.to_xdr_base64(Limits::none()).unwrap();

    let tx_data = SorobanTransactionData {
        ext: ExtensionPoint::V0,
        resources: SorobanResources {
            footprint: LedgerFootprint {
                read_only: Default::default(),
                read_write: Default::default(),
            },
            instructions: 100_000,
            read_bytes: 1_000,
            write_bytes: 500,
        },
        resource_fee: 25_000,
    };
    let tx_data_b64 = tx_data.to_xdr_base64(Limits::none()).unwrap();

    let vault_map = ScVal::Map(Some(ScMap(
        vec![
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("last_check_in".try_into().unwrap())),
                val: ScVal::U64(1_000),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("check_in_interval".try_into().unwrap())),
                val: ScVal::U64(600),
            },
            ScMapEntry {
                key: ScVal::Symbol(ScSymbol("status".try_into().unwrap())),
                val: ScVal::Vec(Some(
                    vec![ScVal::Symbol(ScSymbol("Active".try_into().unwrap()))]
                        .try_into()
                        .unwrap(),
                )),
            },
        ]
        .try_into()
        .unwrap(),
    )));
    let vault_b64 = vault_map.to_xdr_base64(Limits::none()).unwrap();

    let _get_ledger_mock = rpc_server
        .mock("POST", "/")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"method":"getLedgerEntries"}"#.to_string(),
        ))
        .with_status(200)
        .with_body(format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"entries":[{{"xdr":"{acct_b64}"}}]}}}}"#
        ))
        .create_async()
        .await;

    let _sim_relay_mock = rpc_server
        .mock("POST", "/")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"method":"simulateTransaction"}"#.to_string(),
        ))
        .with_status(200)
        .with_body(format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"minResourceFee":"25000","transactionData":"{tx_data_b64}","results":[{{"xdr":"{vault_b64}"}}]}}}}"#
        ))
        .create_async()
        .await;

    let send_mock = rpc_server
        .mock("POST", "/")
        .match_body(mockito::Matcher::PartialJsonString(
            r#"{"method":"sendTransaction"}"#.to_string(),
        ))
        .with_status(200)
        .with_body(r#"{"jsonrpc":"2.0","id":1,"result":{"hash":"relayhash1","status":"PENDING"}}"#)
        .create_async()
        .await;

    let webhook_mock = webhook_server
        .mock("POST", "/hook")
        .with_status(200)
        .create_async()
        .await;

    let sponsor_s = encode_strkey(18 << 3, &[5u8; 32]);
    let contract_c = encode_strkey(2 << 3, &[6u8; 32]);
    let db = init_pool("sqlite::memory:").await.unwrap();
    let config = Config {
        port: 0,
        database_url: "sqlite::memory:".into(),
        stellar_rpc_url: rpc_server.url(),
        network_passphrase: "Test SDF Network ; September 2015".into(),
        contract_ttl_vault: Some(contract_c),
        sponsor_secret_key: Some(sponsor_s),
        max_sponsor_fee_stroops: 1_000_000,
        cors_allowed_origins: vec!["http://localhost:5173".into()],
        reminder_poll_interval_secs: 60,
    };
    let http = reqwest::Client::new();
    let app = build_router(AppState {
        db: db.clone(),
        config: config.clone(),
        http: http.clone(),
    });

    let relay_body = serde_json::json!({
        "vault_id": 1,
        "signature_hex": "aa".repeat(64),
        "authenticator_data_b64": B64.encode([0x05u8; 37]),
        "client_data_json_b64": B64.encode(br#"{"type":"webauthn.get"}"#),
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/relay/checkin")
                .header("content-type", "application/json")
                .body(Body::from(relay_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    send_mock.assert_async().await;

    upsert_reminder(
        &db,
        &UpsertReminderRequest {
            vault_id: 1,
            email: None,
            webhook_url: Some(format!("{}/hook", webhook_server.url())),
            notify_before_secs: 3600,
        },
    )
    .await
    .unwrap();

    run_reminder_tick(&db, &config, &http).await;
    webhook_mock.assert_async().await;
    let updated = get_reminder(&db, 1).await.unwrap().unwrap();
    assert!(updated.last_notified_at.is_some());
}
