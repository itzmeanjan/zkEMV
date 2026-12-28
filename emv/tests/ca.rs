use emv::{CaTable, Error, Result, Scheme};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

const VISA_RID: [u8; 5] = Scheme::VisaFdda.rid();
const MASTERCARD_RID: [u8; 5] = Scheme::MastercardDda.rid();
const AMEX_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x00, 0x25];

const VISA_1408_BIT_KEY_INDEX: u8 = 0x08;
const VISA_1984_BIT_KEY_INDEXES: [u8; 2] = [0x09, 0x94];
const MASTERCARD_1984_BIT_KEY_INDEXES: [u8; 2] = [0x06, 0xEF];
const MASTERCARD_EXPONENT_65537_KEY_INDEX: u8 = 0xF5;

const TEST_KEY_INDEX: u8 = 0x01;
const CIRCUIT_MODULUS_BYTE_LEN: usize = 248;
const LONGER_MODULUS_BYTE_LEN: usize = 256;
const MODULUS_FILL_BYTE: u8 = 0x5A;

struct TestKey {
    rid: [u8; 5],
    modulus: Vec<u8>,
    expires: Option<&'static str>,
}

impl Default for TestKey {
    fn default() -> Self {
        Self {
            rid: VISA_RID,
            modulus: modulus_with_first_byte(0x80),
            expires: None,
        }
    }
}

impl TestKey {
    fn to_json(&self) -> Value {
        let exponent = [3];
        let checksum = Sha1::new()
            .chain_update(self.rid)
            .chain_update([TEST_KEY_INDEX])
            .chain_update(&self.modulus)
            .chain_update(exponent)
            .finalize();
        json!({
            "rid": const_hex::encode_upper(self.rid),
            "index": const_hex::encode_upper([TEST_KEY_INDEX]),
            "exponent": const_hex::encode_upper(exponent),
            "modulus": const_hex::encode_upper(&self.modulus),
            "checksum": const_hex::encode_upper(checksum),
            "expires": self.expires,
        })
    }

    fn to_altered_json(&self, field: &str, value: Value) -> Value {
        let mut key = self.to_json();
        key[field] = value;
        key
    }
}

fn modulus_with_first_byte(first_byte: u8) -> Vec<u8> {
    let mut modulus = vec![MODULUS_FILL_BYTE; CIRCUIT_MODULUS_BYTE_LEN];
    modulus[0] = first_byte;
    modulus
}

fn load(keys: &[Value]) -> Result<CaTable> {
    CaTable::from_json(json!({ "keys": keys }).to_string().as_bytes())
}

fn published_ca_table() -> CaTable {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../resources/data/certificate-authority-public-keys.json");
    CaTable::from_json(&std::fs::read(path).unwrap()).unwrap()
}

fn rejection_reason(loaded: Result<CaTable>) -> &'static str {
    match loaded {
        Err(Error::InvalidCaTable(reason)) => reason,
        other => panic!("accepted or failed otherwise: {other:?}"),
    }
}

#[test]
fn lookup_trusts_every_key_of_the_circuits_width() {
    let table = published_ca_table();
    for (scheme, indexes) in [
        (Scheme::VisaFdda, VISA_1984_BIT_KEY_INDEXES),
        (Scheme::MastercardDda, MASTERCARD_1984_BIT_KEY_INDEXES),
    ] {
        for index in indexes {
            assert!(table.lookup(scheme.rid(), index).is_ok(), "{index:02X}");
        }
    }
}

#[test]
fn lookup_refuses_other_widths_and_exponents() {
    let published = published_ca_table();
    let table_of = |modulus| load(&[TestKey { modulus, ..TestKey::default() }.to_json()]).unwrap();
    for (case, looked_up) in [
        ("1408-bit key", published.lookup(VISA_RID, VISA_1408_BIT_KEY_INDEX)),
        ("exponent 65537", published.lookup(MASTERCARD_RID, MASTERCARD_EXPONENT_65537_KEY_INDEX)),
        ("1983-bit key", table_of(modulus_with_first_byte(0x7F)).lookup(VISA_RID, TEST_KEY_INDEX)),
        ("zero key", table_of(vec![0; CIRCUIT_MODULUS_BYTE_LEN]).lookup(VISA_RID, TEST_KEY_INDEX)),
    ] {
        assert!(matches!(looked_up, Err(Error::UntrustedCaKey)), "{case}: {looked_up:?}");
    }
}

#[test]
fn lookup_trusts_every_rid_of_the_table() {
    let amex_key = TestKey {
        rid: AMEX_RID,
        ..TestKey::default()
    };
    let table = load(&[amex_key.to_json()]).unwrap();
    assert!(table.lookup(AMEX_RID, TEST_KEY_INDEX).is_ok());
    let error = table.lookup(VISA_RID, TEST_KEY_INDEX).unwrap_err();
    assert!(matches!(error, Error::UntrustedCaKey), "{error}");
}

#[test]
fn expires_is_a_date_or_absent() {
    let load_key_expiring = |expires| load(&[TestKey { expires, ..TestKey::default() }.to_json()]);
    for expires in [None, Some("2000-01-01"), Some("2026-09-15"), Some("2099-12-31")] {
        load_key_expiring(expires).unwrap();
    }
    for expires in [
        "2028-13-31",
        "2028-00-31",
        "2028-12-00",
        "2028-12-32",
        "2028-12",
        "28-12-31",
        "2028-12-31-",
        "2028-+9-30",
        "+202-09-30",
        "1999-12-31",
        "9999-12-31",
        "",
    ] {
        assert_eq!(
            rejection_reason(load_key_expiring(Some(expires))),
            "expires is not a YYYY-MM-DD date of the years 2000 to 2099",
            "{expires}"
        );
    }
}

#[test]
fn malformed_tables_are_rejected() {
    assert_eq!(rejection_reason(CaTable::from_json(b"not json")), "not JSON");
    assert_eq!(rejection_reason(CaTable::from_json(br#"{"tables": []}"#)), "no keys array");

    let key = TestKey::default();
    let other_key_of_the_same_length = TestKey {
        modulus: modulus_with_first_byte(0x81),
        ..TestKey::default()
    };
    let cases = [
        ("invalid hex", vec![key.to_altered_json("modulus", json!("XYZ"))]),
        ("RID is not 5 bytes", vec![key.to_altered_json("rid", json!("A0000000"))]),
        ("index is not 1 byte", vec![key.to_altered_json("index", json!("0102"))]),
        ("missing field", vec![key.to_altered_json("checksum", Value::Null)]),
        (
            "checksum mismatch",
            vec![key.to_altered_json("modulus", json!(const_hex::encode_upper(modulus_with_first_byte(0x81))))],
        ),
        (
            "expires is not a YYYY-MM-DD date of the years 2000 to 2099",
            vec![key.to_altered_json("expires", json!(2028))],
        ),
        (
            "two keys of the same length share a RID and index",
            vec![key.to_json(), other_key_of_the_same_length.to_json()],
        ),
    ];
    for (expected_reason, keys) in &cases {
        assert_eq!(rejection_reason(load(keys)), *expected_reason);
    }
}

#[test]
fn keys_of_different_lengths_may_share_a_rid_and_index() {
    let longer_key = TestKey {
        modulus: vec![MODULUS_FILL_BYTE; LONGER_MODULUS_BYTE_LEN],
        ..TestKey::default()
    };
    load(&[TestKey::default().to_json(), longer_key.to_json()]).unwrap();
}
