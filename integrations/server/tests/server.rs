//! The server, and a phone that proves with the emv crate's mock card. Needs
//! `circuits/target/*.json`: run `nargo compile --workspace` in `circuits/`.

#[path = "../../../emv/tests/common/mock.rs"]
mod mock;

use std::{collections::HashMap, sync::LazyLock, time::Duration};

use emv::{BinTable, Challenge, ProvingKey, Received, Scheme, VerifyingKey, prepare};
use reqwest::StatusCode;
use serde_json::{Value, json};
use zkcard_verifier::{Config, router};

/// The mock card's `8F`: the test CA key.
const TEST_CA_INDEX: &str = "ee";
const TTL: Duration = Duration::from_secs(60);

static KEYS: LazyLock<HashMap<Scheme, (ProvingKey, VerifyingKey)>> = LazyLock::new(|| {
    [Scheme::VisaFdda, Scheme::MastercardDda]
        .map(|s| (s, prepare(&mock::compiled(s)).unwrap()))
        .into()
});

static BINS: LazyLock<BinTable> = LazyLock::new(|| {
    let path = format!("{}/fixtures/bin-table.json", mock::circuits());
    BinTable::from_json(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
});

/// Starts a server on a free port; returns its base URL.
async fn server(ttl: Duration) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = router(Config {
        public_url: base.parse().unwrap(),
        ca_table: mock::test_ca_table(),
        bin_table: BINS.clone(),
        verifying_keys: KEYS.values().map(|(_, vk)| vk.clone()).collect(),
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
    let origin = url.strip_prefix("http://").unwrap().split('/').next().unwrap().to_owned();
    (url, origin)
}

async fn fetch(url: &str, origin: &str) -> Challenge<Received> {
    let response = reqwest::get(url).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    Challenge::from_bytes(&const_hex::decode(body["challenge"].as_str().unwrap()).unwrap(), origin).unwrap()
}

fn prove(challenge: &Challenge<Received>, scheme: Scheme) -> Vec<u8> {
    let (ca, card) = mock::tap(challenge, scheme);
    KEYS[&scheme].0.prove(challenge, &ca, &card, Some(&BINS)).unwrap().to_bytes().unwrap()
}

async fn answer(url: &str, rid: &str, proof: Vec<u8>) -> (StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(format!("{url}?rid={rid}&index={TEST_CA_INDEX}"))
        .body(proof)
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn rid(scheme: Scheme) -> String {
    const_hex::encode(scheme.rid())
}

/// The full flow: the link opens the request, the card answers, the page sees the outcome.
async fn session(base: &str, request: Value, scheme: Scheme) -> Value {
    let created = create(base, request).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;
    assert_eq!(
        answer(&url, &rid(scheme), prove(&challenge, scheme)).await,
        (StatusCode::OK, json!({ "verified": true }))
    );
    status(base, &created).await
}

fn icc_modulus(scheme: Scheme) -> Vec<u8> {
    let path = format!("{}/fixtures/{}.json", mock::circuits(), mock::package(scheme));
    mock::unhex(&mock::read_json(&path)["testIccKey"]["modulus"])
}

#[tokio::test(flavor = "multi_thread")]
async fn card_answers_and_the_page_sees_the_outcome() {
    let base = server(TTL).await;
    for (scheme, country, brand) in [(Scheme::VisaFdda, 999, "VISA"), (Scheme::MastercardDda, 998, "MASTERCARD")] {
        let created = create(&base, json!({ "scope": "verifier", "disclose": ["country", "brand"] })).await;
        let (url, origin) = open(created["link"].as_str().unwrap());
        assert_eq!(url, created["url"].as_str().unwrap());
        assert!(created["qr_svg"].as_str().unwrap().contains("<svg"));
        assert_eq!(status(&base, &created).await, json!({ "state": "pending" }));

        let challenge = fetch(&url, &origin).await;
        let nullifier = const_hex::encode(challenge.nullifier_of(&icc_modulus(scheme)).unwrap().to_bytes());
        assert_eq!(
            answer(&url, &rid(scheme), prove(&challenge, scheme)).await,
            (StatusCode::OK, json!({ "verified": true }))
        );
        assert_eq!(
            status(&base, &created).await,
            json!({
                "state": "verified",
                "nullifier": nullifier,
                "bin": { "country": country, "card_type": null, "brand": brand, "commercial": null },
            })
        );

        assert_eq!(reqwest::get(&url).await.unwrap().status(), StatusCode::GONE);
        assert_eq!(answer(&url, &rid(scheme), prove(&challenge, scheme)).await.0, StatusCode::GONE);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nullifier_follows_the_scope() {
    let base = server(TTL).await;
    let nullifier = async |scope: Value| session(&base, json!({ "scope": scope }), Scheme::VisaFdda).await["nullifier"].clone();
    let verifier = nullifier(json!("verifier")).await;
    assert!(verifier.is_string());
    assert_eq!(nullifier(json!("verifier")).await, verifier);

    let poll = nullifier(json!({ "event": "poll-2026-11" })).await;
    assert!(poll.is_string());
    assert_ne!(poll, verifier);
    assert_eq!(nullifier(json!({ "event": "poll-2026-11" })).await, poll);
    assert_ne!(nullifier(json!({ "event": "poll-2026-12" })).await, poll);

    assert_eq!(nullifier(json!("unlinkable")).await, Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_proof_uses_up_the_request() {
    let base = server(TTL).await;
    let created = create(&base, json!({ "scope": "verifier" })).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;

    let (status_code, reply) = answer(&url, &rid(Scheme::VisaFdda), b"not a proof".to_vec()).await;
    assert_eq!(status_code, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(reply["error"].is_string());
    assert_eq!(status(&base, &created).await["state"], "rejected");

    let proof = prove(&challenge, Scheme::VisaFdda);
    assert_eq!(answer(&url, &rid(Scheme::VisaFdda), proof).await.0, StatusCode::GONE);
    assert_eq!(reqwest::get(&url).await.unwrap().status(), StatusCode::GONE);
}

/// A relayed request: the phone authenticated another origin, so its scope differs.
#[tokio::test(flavor = "multi_thread")]
async fn answer_under_another_origin_is_rejected() {
    let base = server(TTL).await;
    let created = create(&base, json!({ "scope": "verifier" })).await;
    let (url, _) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, "other.example").await;
    let (status_code, reply) = answer(&url, &rid(Scheme::MastercardDda), prove(&challenge, Scheme::MastercardDda)).await;
    assert_eq!(status_code, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(status(&base, &created).await, json!({ "state": "rejected", "error": reply["error"] }));
}

/// A malformed query or an oversized body never reaches the challenge.
#[tokio::test(flavor = "multi_thread")]
async fn malformed_answers_leave_the_request_open() {
    let base = server(TTL).await;
    let created = create(&base, json!({ "scope": "verifier" })).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;
    let proof = prove(&challenge, Scheme::VisaFdda);

    assert_eq!(answer(&url, "a0000000", proof.clone()).await.0, StatusCode::BAD_REQUEST);
    let no_query = reqwest::Client::new().post(&url).body("proof").send().await.unwrap();
    assert_eq!(no_query.status(), StatusCode::BAD_REQUEST);
    assert_eq!(answer(&url, &rid(Scheme::VisaFdda), vec![0; 2 << 20]).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(status(&base, &created).await["state"], "pending");

    assert_eq!(answer(&url, &rid(Scheme::VisaFdda), proof).await.0, StatusCode::OK);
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

    let created = create(&base, json!({ "scope": "verifier" })).await;
    let (url, origin) = open(created["link"].as_str().unwrap());
    let challenge = fetch(&url, &origin).await;
    assert_eq!(created["id"].as_str().unwrap().len(), 64);
    tokio::time::sleep(Duration::from_millis(600)).await;

    assert_eq!(reqwest::get(&url).await.unwrap().status(), StatusCode::GONE);
    assert_eq!(
        answer(&url, &rid(Scheme::VisaFdda), prove(&challenge, Scheme::VisaFdda)).await.0,
        StatusCode::GONE
    );
    assert_eq!(status(&base, &created).await, json!({ "state": "expired" }));
}

#[tokio::test(flavor = "multi_thread")]
async fn page_and_malformed_creations() {
    let base = server(TTL).await;
    let page = reqwest::get(&base).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert!(page.text().await.unwrap().contains("<title>zkCard verifier</title>"));

    for request in [json!({}), json!({ "scope": "everyone" }), json!({ "scope": "verifier", "disclose": ["pan"] })] {
        let response = reqwest::Client::new().post(format!("{base}/requests")).json(&request).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{request}");
    }
}
