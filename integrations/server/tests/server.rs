//! The server, and a phone that proves with the emv crate's mock card. Needs
//! `circuits/target/*.json`: run `nargo compile --workspace` in `circuits/`.

#[path = "../../../emv/tests/common/mock.rs"]
mod mock;

use std::{sync::LazyLock, time::Duration};

use emv::{BinTable, Challenge, CompiledCircuit, Origin, ProvingKeys, Received, VerifyingKey, VerifyingKeys, YearMonth};
use mock::{MockTap, TestCircuit};
use reqwest::StatusCode;
use serde_json::{Value, json};
use time::OffsetDateTime;
use zkcard_verifier::{Config, router};

const TTL: Duration = Duration::from_secs(60);

/// The phone's proving keys, and the bytes of the server's verifying keys.
static KEYS: LazyLock<(ProvingKeys, Vec<Vec<u8>>)> = LazyLock::new(|| {
    let (proving_keys, verifying_keys): (Vec<_>, Vec<_>) = TestCircuit::ALL
        .map(|circuit| {
            CompiledCircuit::from_nargo_json(&mock::compiled_circuit_json(circuit))
                .unwrap()
                .prepare()
                .unwrap()
        })
        .into_iter()
        .unzip();
    let verifying_keys = verifying_keys.iter().map(|key| key.to_bytes().unwrap()).collect();
    (ProvingKeys::new(proving_keys).unwrap(), verifying_keys)
});

fn bin_table() -> BinTable {
    let path = format!("{}/fixtures/bin-table.json", mock::circuits_directory());
    BinTable::from_json(&std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))).unwrap()
}

fn current_month() -> YearMonth {
    let now = OffsetDateTime::now_utc();
    YearMonth::new(now.year().try_into().unwrap(), now.month().into()).unwrap()
}

/// Starts a server on a free port; returns its base URL.
async fn server(ttl: Duration) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = router(Config {
        public_url: base.parse().unwrap(),
        ca_table: mock::test_ca_table(),
        bin_table: bin_table(),
        verifying_keys: VerifyingKeys::new(KEYS.1.iter().map(|bytes| VerifyingKey::from_bytes(bytes).unwrap())).unwrap(),
        ttl,
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

async fn create(base: &str, request: Value) -> Value {
    let response = reqwest::Client::new().post(format!("{base}/requests")).json(&request).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn status(base: &str, created: &Value) -> Value {
    let id = created["id"].as_str().unwrap();
    reqwest::get(format!("{base}/requests/{id}/status")).await.unwrap().json().await.unwrap()
}

/// zkCard opening the link: the request URL, and the origin it derives from that URL.
fn open(link: &str) -> (String, String) {
    let encoded = link.strip_prefix("zkcard://request?u=").unwrap();
    let mut url = Vec::new();
    let mut bytes = encoded.bytes();
    while let Some(b) = bytes.next() {
        url.push(if b == b'%' {
            let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
            const_hex::decode_to_array::<_, 1>(hex).unwrap()[0]
        } else {
            b
        });
    }
    let url = String::from_utf8(url).unwrap();
    let origin = url.strip_prefix("http://").unwrap().split([':', '/']).next().unwrap().to_owned();
    (url, origin)
}

async fn fetch(url: &str, origin: &str) -> Challenge<Received> {
    let response = reqwest::get(url).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    let bytes = const_hex::decode(body["challenge"].as_str().unwrap()).unwrap();
    Challenge::from_bytes(&bytes, Origin::try_from(origin).unwrap(), current_month()).unwrap()
}

fn prove(challenge: &Challenge<Received>, circuit: TestCircuit) -> Vec<u8> {
    let tap = MockTap::of_circuit(challenge, circuit);
    let proof = KEYS.0.prove(challenge, &tap.ca_key, &tap.card().unwrap(), Some(&bin_table()));
    proof.unwrap().to_bytes().unwrap()
}

async fn answer(url: &str, proof: Vec<u8>) -> (StatusCode, Value) {
    let response = reqwest::Client::new().post(url).body(proof).send().await.unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// The full flow: the link opens the request, the card answers, the page sees the outcome.
async fn session(base: &str, request: Value, circuit: TestCircuit) -> Value {
    let created = create(base, request).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;
    assert_eq!(answer(&url, prove(&challenge, circuit)).await, (StatusCode::OK, json!({ "verified": true })));
    status(base, &created).await
}

fn icc_modulus(circuit: TestCircuit) -> Vec<u8> {
    let path = format!("{}/fixtures/{}.json", mock::circuits_directory(), circuit.name());
    mock::decode_hex(&mock::read_json(&path)["testIccKey"]["modulus"])
}

#[tokio::test(flavor = "multi_thread")]
async fn card_answers_and_the_page_sees_the_outcome() {
    let base = server(TTL).await;
    for (circuit, country, brand) in [(TestCircuit::VisaFdda, 999, "VISA"), (TestCircuit::MastercardDda, 998, "MASTERCARD")] {
        let created = create(&base, json!({ "disclose": ["country", "brand"] })).await;
        let (url, origin) = open(created["link"].as_str().unwrap());
        assert_eq!(url, created["url"].as_str().unwrap());
        assert!(created["qr_svg"].as_str().unwrap().contains("<svg"));
        assert_eq!(status(&base, &created).await, json!({ "state": "pending" }));

        let challenge = fetch(&url, &origin).await;
        let nullifier = const_hex::encode(challenge.nullifier_of(&icc_modulus(circuit)).unwrap().to_be_bytes());
        assert_eq!(answer(&url, prove(&challenge, circuit)).await, (StatusCode::OK, json!({ "verified": true })));
        assert_eq!(
            status(&base, &created).await,
            json!({
                "state": "verified",
                "nullifier": nullifier,
                "bin": { "country": country, "card_type": null, "brand": brand, "commercial": null },
            })
        );

        assert_eq!(reqwest::get(&url).await.unwrap().status(), StatusCode::GONE);
        assert_eq!(answer(&url, prove(&challenge, circuit)).await.0, StatusCode::GONE);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nullifier_follows_the_context() {
    let base = server(TTL).await;
    let nullifier = async |request: Value| session(&base, request, TestCircuit::VisaFdda).await["nullifier"].clone();
    let whole_origin = nullifier(json!({})).await;
    assert!(whole_origin.is_string());
    assert_eq!(nullifier(json!({ "context": null })).await, whole_origin);

    let poll = nullifier(json!({ "context": "poll-2026-11" })).await;
    assert!(poll.is_string());
    assert_ne!(poll, whole_origin);
    assert_eq!(nullifier(json!({ "context": "poll-2026-11" })).await, poll);
    assert_ne!(nullifier(json!({ "context": "poll-2026-12" })).await, poll);
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_proof_uses_up_the_request() {
    let base = server(TTL).await;
    let created = create(&base, json!({})).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;

    let (status_code, reply) = answer(&url, b"not a proof".to_vec()).await;
    assert_eq!(status_code, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(reply["error"].is_string());
    assert_eq!(status(&base, &created).await["state"], "rejected");

    let proof = prove(&challenge, TestCircuit::VisaFdda);
    assert_eq!(answer(&url, proof).await.0, StatusCode::GONE);
    assert_eq!(reqwest::get(&url).await.unwrap().status(), StatusCode::GONE);
}

/// A relayed request: the phone authenticated another origin, so its scope differs.
#[tokio::test(flavor = "multi_thread")]
async fn answer_under_another_origin_is_rejected() {
    let base = server(TTL).await;
    let created = create(&base, json!({})).await;
    let (url, _) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, "other.example").await;
    let (status_code, reply) = answer(&url, prove(&challenge, TestCircuit::MastercardDda)).await;
    assert_eq!(status_code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(status(&base, &created).await, json!({ "state": "rejected", "error": reply["error"] }));
}

/// An oversized body never reaches the challenge.
#[tokio::test(flavor = "multi_thread")]
async fn oversized_answer_leaves_the_request_open() {
    let base = server(TTL).await;
    let created = create(&base, json!({})).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;
    let proof = prove(&challenge, TestCircuit::VisaFdda);

    assert_eq!(answer(&url, vec![0; 2 << 20]).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(status(&base, &created).await["state"], "pending");

    assert_eq!(answer(&url, proof).await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_and_expired_requests() {
    let base = server(Duration::from_millis(500)).await;
    for id in ["0".repeat(64), "xyz".to_owned(), "00".repeat(16)] {
        assert_eq!(reqwest::get(format!("{base}/requests/{id}")).await.unwrap().status(), StatusCode::NOT_FOUND);
        assert_eq!(
            reqwest::get(format!("{base}/requests/{id}/status")).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    let created = create(&base, json!({})).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;
    assert_eq!(created["id"].as_str().unwrap().len(), 64);
    tokio::time::sleep(Duration::from_millis(600)).await;

    assert_eq!(reqwest::get(&url).await.unwrap().status(), StatusCode::GONE);
    assert_eq!(answer(&url, prove(&challenge, TestCircuit::VisaFdda)).await.0, StatusCode::GONE);
    assert_eq!(status(&base, &created).await, json!({ "state": "expired" }));
}

#[tokio::test(flavor = "multi_thread")]
async fn page_and_malformed_creations() {
    let base = server(TTL).await;
    let page = reqwest::get(&base).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert!(page.text().await.unwrap().contains("<title>zkCard verifier</title>"));

    for request in [json!({ "context": 1 }), json!({ "disclose": ["pan"] })] {
        let response = reqwest::Client::new().post(format!("{base}/requests")).json(&request).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{request}");
    }

    for context in [String::new(), "x".repeat(256)] {
        let response = reqwest::Client::new()
            .post(format!("{base}/requests"))
            .json(&json!({ "context": context }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
