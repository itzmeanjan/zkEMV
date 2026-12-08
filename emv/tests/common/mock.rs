//! A mock card: the circuits' synthetic taps, whose signed dynamic data is
//! re-signed with the fixture's test ICC key for whatever challenge the prover received.
//! Its CA key's private key is public, so only a verifier that trusts the test CA table
//! accepts it. Shared by the tests, the bench and the examples.

use emv::{CaKey, CaTable, Card, Certificates, Challenge, MastercardDda, Received, Scheme, VisaFdda};
use num_bigint::BigUint;
use serde_json::Value;
use sha1::{Digest, Sha1};

/// `ZKEMV_CIRCUITS` overrides the build-time path, e.g. when the bench runs on another device.
pub(crate) fn circuits() -> String {
    std::env::var("ZKEMV_CIRCUITS").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../circuits").to_owned())
}

pub(crate) fn package(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::VisaFdda => "visa_fdda",
        Scheme::MastercardDda => "mastercard_dda",
    }
}

pub(crate) fn compiled(scheme: Scheme) -> Vec<u8> {
    let path = format!("{}/target/{}.json", circuits(), package(scheme));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}; run `nargo compile --workspace` in circuits/"))
}

pub(crate) fn read_json(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

pub(crate) fn unhex(v: &Value) -> Vec<u8> {
    const_hex::decode(v.as_str().unwrap()).unwrap()
}

/// The synthetic taps' test CA key. Its private key is public, via the fixture
/// generator's seed, so only tests may trust it.
pub(crate) fn test_ca_table() -> CaTable {
    let path = format!("{}/fixtures/test-ca-keys.json", circuits());
    CaTable::from_json(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

/// The CA key the scheme's synthetic tap names, and its card data, as if tapped with
/// `challenge`.
pub(crate) fn tap(challenge: &Challenge<Received>) -> (CaKey, Card) {
    tap_fixture(challenge, package(challenge.scheme()))
}

/// As [`tap`], for the synthetic tap `fixtures/<fixture>.json`.
pub(crate) fn tap_fixture(challenge: &Challenge<Received>, fixture: &str) -> (CaKey, Card) {
    let scheme = challenge.scheme();
    let circuits = circuits();
    let doc = read_json(&format!("{circuits}/fixtures/{fixture}.json"));
    let optional_tag = |t: &str| -> Option<Vec<u8>> {
        let el = doc["elements"].as_array().unwrap().iter().find(|e| e["tag"] == t);
        el.map(|e| unhex(&e["value"]))
    };
    let tag = |t: &str| -> Vec<u8> { optional_tag(t).unwrap_or_else(|| panic!("no tag {t}")) };
    let static_data = static_data(&doc, &optional_tag("9F4A").unwrap_or_default(), &tag("82"));

    let rid = unhex(&doc["selectedAid"])[..5].try_into().unwrap();
    let ca = test_ca_table().lookup(challenge, rid, tag("8F")[0]).unwrap();

    let terminal_data = match challenge.transaction() {
        Some(t) => [&challenge.nonce()[..], &t.amount_authorised, &t.currency_code, &tag("9F69")].concat(),
        None => challenge.nonce().to_vec(),
    };
    let sdad = resign(&doc["testIccKey"], &tag("9F4B"), &terminal_data);
    let card = match scheme {
        Scheme::VisaFdda => Card::VisaFdda(VisaFdda {
            issuer_pubkey_cert: tag("90"),
            issuer_pubkey_exponent: tag("9F32")[0],
            icc_pubkey_cert: tag("9F46"),
            icc_pubkey_exponent: tag("9F47")[0],
            static_data_to_authenticate: static_data,
            signed_dynamic_app_data: sdad,
            card_auth_related_data: tag("9F69"),
        }),
        Scheme::MastercardDda => Card::MastercardDda(MastercardDda {
            certificates: Certificates {
                issuer_pubkey_cert: tag("90"),
                issuer_pubkey_remainder: tag("92"),
                issuer_pubkey_exponent: tag("9F32")[0],
                icc_pubkey_cert: tag("9F46"),
                icc_pubkey_remainder: optional_tag("9F48").unwrap_or_default(),
                icc_pubkey_exponent: tag("9F47")[0],
                static_data_to_authenticate: static_data,
            },
            signed_dynamic_app_data: sdad,
        }),
    };
    (ca, card)
}

/// Book 3 10.3's static data to authenticate, for records shorter than 256 bytes.
fn static_data(doc: &Value, tag_list: &[u8], aip: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in doc["afl"].as_array().unwrap() {
        let (sfi, first, count) = (
            entry["sfi"].as_u64().unwrap(),
            entry["first"].as_u64().unwrap(),
            entry["odaRecords"].as_u64().unwrap(),
        );
        for rec in first..first + count {
            let label = format!("sfi={sfi} rec={rec}");
            let exchange = doc["exchanges"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"].as_str().unwrap().contains(&label))
                .unwrap();
            let response = unhex(&exchange["response"]);
            let record = &response[..response.len() - 2];
            assert_eq!(record[0], 0x70);
            let (len, at) = match record[1] {
                0x81 => (usize::from(record[2]), 3),
                len if len < 0x80 => (usize::from(len), 2),
                _ => unimplemented!("record length form"),
            };
            out.extend(&record[at..at + len]);
        }
    }
    if tag_list == [0x82] {
        out.extend(aip);
    }
    out
}

/// Re-signs a Book 2 table 17 SDAD for other terminal data: keeps its recovered header and
/// dynamic data, replaces its SHA-1.
fn resign(icc_key: &Value, sdad: &[u8], terminal_data: &[u8]) -> Vec<u8> {
    let n = BigUint::from_bytes_be(&unhex(&icc_key["modulus"]));
    let d = BigUint::from_bytes_be(&unhex(&icc_key["privateExponent"]));
    let mut m = be_bytes(&BigUint::from_bytes_be(sdad).modpow(&BigUint::from(3u8), &n), sdad.len());
    let hash_at = m.len() - 21;
    let digest = Sha1::new().chain_update(&m[1..hash_at]).chain_update(terminal_data).finalize();
    m[hash_at..hash_at + 20].copy_from_slice(&digest);
    be_bytes(&BigUint::from_bytes_be(&m).modpow(&d, &n), sdad.len())
}

fn be_bytes(n: &BigUint, len: usize) -> Vec<u8> {
    let bytes = n.to_bytes_be();
    [vec![0; len - bytes.len()], bytes].concat()
}
