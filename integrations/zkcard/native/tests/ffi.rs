//! Drives the C ABI as the app does. Needs `circuits/target/*.json` (`nargo compile --workspace`).

use std::sync::Once;

use serde_json::{Value, json};
use zkemv::{zkemv_call, zkemv_free};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");

fn call(method: &str, input: &Value, blob: &[u8]) -> Result<Vec<u8>, String> {
    let input = if input.is_null() { Vec::new() } else { input.to_string().into_bytes() };
    // SAFETY: each pointer is valid for its length for the call.
    let result = unsafe { zkemv_call(method.as_ptr(), method.len(), input.as_ptr(), input.len(), blob.as_ptr(), blob.len()) };
    let data = if result.data.len == 0 {
        Vec::new()
    } else {
        // SAFETY: the library returned `len` readable bytes at `ptr`.
        unsafe { std::slice::from_raw_parts(result.data.ptr, result.data.len) }.to_vec()
    };
    // SAFETY: returned by `zkemv_call`, freed once.
    unsafe { zkemv_free(result.data) };
    if result.status == 0 {
        Ok(data)
    } else {
        Err(String::from_utf8(data).unwrap())
    }
}

fn call_json(method: &str, input: &Value, blob: &[u8]) -> Result<Value, String> {
    call(method, input, blob).map(|out| serde_json::from_slice(&out).unwrap())
}

fn setup() {
    static KEYS: Once = Once::new();
    KEYS.call_once(|| {
        for package in ["visa_fdda", "mastercard_dda"] {
            let path = format!("{ROOT}/circuits/target/{package}.json");
            let circuit = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}; run `nargo compile --workspace` in circuits/"));
            let (proving_key, verifying_key) = emv::CompiledCircuit::from_nargo_json(&circuit).unwrap().prepare().unwrap();
            call_json("load_proving_key", &Value::Null, &proving_key.to_bytes().unwrap()).unwrap();
            call_json("load_verifying_key", &Value::Null, &verifying_key.to_bytes().unwrap()).unwrap();
        }
        let table = std::fs::read(format!("{ROOT}/resources/data/certificate-authority-public-keys.json")).unwrap();
        call_json("load_ca_table", &Value::Null, &table).unwrap();
        let bins = std::fs::read(format!("{ROOT}/resources/data/bin-table.json")).unwrap();
        let root = call_json("load_bin_table", &Value::Null, &bins).unwrap();
        assert_eq!(root["root"].as_str().unwrap().len(), 64);
    });
}

fn issue() -> Value {
    issue_disclosing(&json!([]))
}

fn issue_disclosing(disclose: &Value) -> Value {
    call_json("issue", &json!({ "origin": "zkemv.test", "year": 2026, "month": 9, "disclose": disclose }), &[]).unwrap()
}

fn receive(issued: &Value, month: u8) -> Result<Value, String> {
    let request = json!({ "challenge": issued["challenge"], "origin": "zkemv.test", "year": 2026, "month": month });
    call_json("receive", &request, &[])
}

/// A Visa card of the circuit's key lengths, with no valid signature.
fn unsigned_card(ca_index: u8) -> Value {
    json!({
        "rid": "a000000003",
        "ca_index": ca_index,
        "oda_method": "fdda",
        "signed_records": ["00"],
        "objects": {
            "90": "00".repeat(248),
            "9f32": "03",
            "9f46": "00".repeat(176),
            "9f47": "03",
            "9f4b": "00".repeat(128),
            "9f69": "01000000000000",
        },
    })
}

#[test]
fn self_test_proves_and_verifies_each_circuit() {
    setup();
    for circuit in ["visa_fdda", "mastercard_dda"] {
        let run = || {
            call_json(
                "self_test",
                &json!({ "circuit": circuit, "origin": "zkemv.test", "year": 2026, "month": 9 }),
                &[],
            )
            .unwrap()
        };
        let (first, second) = (run(), run());
        assert!(first["proof_bytes"].as_u64().unwrap() > 0);
        assert!(first["prove_ms"].as_f64().unwrap() > 0.0);
        assert!(first["nullifier"].is_string());
        assert_eq!(first["nullifier"], second["nullifier"], "one card, one origin");
        assert_eq!(first["bin"], json!({ "country": null, "card_type": null, "brand": null, "commercial": null }));
    }
}

#[test]
fn receive_returns_what_the_tap_sends() {
    setup();
    let received = receive(&issue(), 9).unwrap();
    assert_eq!(received["nonce"].as_str().unwrap().len(), 8);
    assert_eq!(received["amount_authorised"], "000000000000");
    assert_eq!(received["currency_code"], "0000");
    assert_eq!(received["disclose"], json!([]));
}

#[test]
fn receive_rejects_a_challenge_of_another_month() {
    setup();
    let error = receive(&issue(), 10).unwrap_err();
    assert!(error.contains("month"), "{error}");
}

#[test]
fn receive_lists_the_bin_attributes_asked_for() {
    setup();
    let received = receive(&issue_disclosing(&json!(["commercial", "country"])), 9).unwrap();
    assert_eq!(received["disclose"], json!(["country", "commercial"]));
}

#[test]
fn forget_drops_the_issued_challenge() {
    setup();
    let id = issue()["id"].clone();
    call_json("forget", &json!({ "id": id }), &[]).unwrap();
    let error = call_json("verify", &json!({ "id": id }), &[]).unwrap_err();
    assert!(error.contains("no issued challenge"), "{error}");
}

#[test]
fn check_card_accepts_only_supported_cards() {
    setup();
    let check = |card: &Value| call_json("check_card", &json!({ "card": card }), &[]);
    check(&unsigned_card(0x09)).unwrap();

    // `EE` is the test CA: only the self-test trusts it.
    let error = check(&unsigned_card(0xEE)).unwrap_err();
    assert!(error.contains("CA key table has no key"), "{error}");

    let mut other_key_length = unsigned_card(0x09);
    other_key_length["objects"]["9f4b"] = json!("00".repeat(112));
    let error = check(&other_key_length).unwrap_err();
    assert!(error.contains("no available proving key"), "{error}");

    let mut no_certificate = unsigned_card(0x09);
    no_certificate["objects"].as_object_mut().unwrap().remove("90");
    let error = check(&no_certificate).unwrap_err();
    assert!(error.contains("issuer public key certificate (90)"), "{error}");
}

#[test]
fn prove_rejects_a_ca_key_outside_the_table() {
    setup();
    let request = json!({
        "challenge": issue()["challenge"],
        "origin": "zkemv.test",
        "year": 2026,
        "month": 9,
        "card": unsigned_card(0xEE),
    });
    let error = call("prove", &request, &[]).unwrap_err();
    assert!(error.contains("CA key table has no key"), "{error}");
}

#[test]
fn rejects_malformed_calls() {
    for (method, input, expected) in [
        ("nope", Value::Null, "unknown method"),
        ("issue", Value::Null, "malformed request"),
        ("issue", json!({ "origin": "zkemv.test", "year": 2026, "month": 13 }), "not a month"),
        ("issue", json!({ "origin": "https://zkemv.test", "year": 2026, "month": 9 }), "DNS host name"),
        (
            "receive",
            json!({ "challenge": "ff", "origin": "zkemv.test", "year": 2026, "month": 9 }),
            "malformed challenge",
        ),
    ] {
        let error = call(method, &input, &[]).unwrap_err();
        assert!(error.contains(expected), "{method}: {error}");
    }
    assert!(call("load_proving_key", &Value::Null, b"not a key").is_err());
}
