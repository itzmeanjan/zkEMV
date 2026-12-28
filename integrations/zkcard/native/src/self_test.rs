//! Proves and verifies a synthetic tap from `circuits/fixtures/` with the loaded keys, to
//! time both on the device without a card. The tap's SDAD is re-signed for a fresh
//! challenge with the fixture's test ICC key, as `emv/tests/common/mock.rs` does. Its CA
//! is the test CA, whose private key is public, so the table is used here only. The challenge
//! asks for no BIN attributes: the synthetic PANs are in no real BIN table.

use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use emv::{CaTable, Card, Challenge, DataObject, FDDA_AMOUNT_AUTHORISED, FDDA_CURRENCY_CODE, OdaMethod, Origin, Proof, Received, YearMonth};
use num_bigint::BigUint;
use serde::Deserialize;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

use crate::api::{IssueRequest, proving_key, verified_json, verifying_key};

const VISA_FDDA: &[u8] = include_bytes!("../../../../circuits/fixtures/visa_fdda.json");
const MASTERCARD_DDA: &[u8] = include_bytes!("../../../../circuits/fixtures/mastercard_dda.json");
const TEST_CA_KEYS: &[u8] = include_bytes!("../../../../circuits/fixtures/test-ca-keys.json");

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TestCircuit {
    VisaFdda,
    MastercardDda,
}

impl TestCircuit {
    fn fixture(self) -> &'static [u8] {
        match self {
            Self::VisaFdda => VISA_FDDA,
            Self::MastercardDda => MASTERCARD_DDA,
        }
    }

    fn oda_method(self) -> OdaMethod {
        match self {
            Self::VisaFdda => OdaMethod::Fdda,
            Self::MastercardDda => OdaMethod::Dda,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct Request {
    circuit: TestCircuit,
    origin: String,
    year: u16,
    month: u8,
}

pub(crate) fn run(request: &Request) -> Result<Value> {
    let tap: Value = serde_json::from_slice(request.circuit.fixture())?;
    let issued = IssueRequest {
        origin: request.origin.clone(),
        context: None,
        year: request.year,
        month: request.month,
        disclose: Vec::new(),
    }
    .challenge()?;
    let current_month = YearMonth::new(request.year, request.month)?;
    let received = Challenge::from_bytes(&issued.to_bytes(), Origin::try_from(request.origin.as_str())?, current_month)?;

    let ca_table = CaTable::from_json(TEST_CA_KEYS)?;
    let rid = unhex(tap.get("selectedAid").context("no selectedAid")?)?
        .get(..5)
        .context("short AID")?
        .try_into()?;
    let ca_index = *required(&tap, &[0x8F])?.first().context("empty 8F")?;
    let card = signed_card(&tap, &received, request.circuit.oda_method())?;
    let proving_key = proving_key(&card)?;

    let start = Instant::now();
    let proof = proving_key.prove(&received, &ca_table.lookup(rid, ca_index)?, &card, None)?;
    let prove = start.elapsed();
    let bytes = proof.to_bytes()?;
    let verifying_key = verifying_key(&proof)?;

    let start = Instant::now();
    let proof = Proof::from_bytes(&bytes)?;
    let verified = verifying_key.verify(issued, &ca_table.lookup_by_proof(&proof)?, &proof)?;
    let verify = start.elapsed();

    let mut out = json!({
        "prove_ms": prove.as_secs_f64() * 1e3,
        "verify_ms": verify.as_secs_f64() * 1e3,
        "proof_bytes": bytes.len(),
    });
    if let (Some(out), Value::Object(verified)) = (out.as_object_mut(), verified_json(&verified)) {
        out.extend(verified);
    }
    Ok(out)
}

fn unhex(value: &Value) -> Result<Vec<u8>> {
    Ok(const_hex::decode(value.as_str().context("not a hex string")?)?)
}

fn required(tap: &Value, tag: &[u8]) -> Result<Vec<u8>> {
    optional(tap, tag)?.ok_or_else(|| anyhow!("no tag {}", const_hex::encode_upper(tag)))
}

fn optional(tap: &Value, tag: &[u8]) -> Result<Option<Vec<u8>>> {
    let tag = const_hex::encode_upper(tag);
    let elements = tap["elements"].as_array().context("no elements")?;
    elements
        .iter()
        .find(|element| element["tag"] == tag.as_str())
        .map(|element| unhex(&element["value"]))
        .transpose()
}

fn signed_card(tap: &Value, challenge: &Challenge<Received>, oda_method: OdaMethod) -> Result<Card> {
    let terminal_data = match oda_method {
        OdaMethod::Fdda => [
            &challenge.nonce()[..],
            &FDDA_AMOUNT_AUTHORISED,
            &FDDA_CURRENCY_CODE,
            &required(tap, DataObject::CardAuthenticationRelatedData.tag())?,
        ]
        .concat(),
        OdaMethod::Dda => challenge.nonce().to_vec(),
    };
    let sdad = resign(
        &tap["testIccKey"],
        &required(tap, DataObject::SignedDynamicApplicationData.tag())?,
        &terminal_data,
    )?;
    Ok(Card::new(oda_method, &signed_records(tap)?, |object| match object {
        DataObject::SignedDynamicApplicationData => Some(sdad.clone()),
        _ => optional(tap, object.tag()).ok().flatten(),
    })?)
}

/// The template `70` values of the AFL's ODA records.
fn signed_records(tap: &Value) -> Result<Vec<Vec<u8>>> {
    let mut records = Vec::new();
    for entry in tap["afl"].as_array().context("no AFL")? {
        let field = |name: &str| entry[name].as_u64().ok_or_else(|| anyhow!("AFL entry without {name}"));
        let (sfi, first, count) = (field("sfi")?, field("first")?, field("odaRecords")?);
        for number in first..first.saturating_add(count) {
            let label = format!("sfi={sfi} rec={number}");
            let exchange = tap["exchanges"]
                .as_array()
                .context("no exchanges")?
                .iter()
                .find(|exchange| exchange["label"].as_str().is_some_and(|text| text.contains(&label)))
                .ok_or_else(|| anyhow!("no record {label}"))?;
            let response = unhex(&exchange["response"])?;
            let record = response.get(..response.len().saturating_sub(2)).context("short response")?;
            let (len, start): (usize, usize) = match record {
                [0x70, 0x81, len, ..] => (usize::from(*len), 3),
                [0x70, len, ..] if *len < 0x80 => (usize::from(*len), 2),
                _ => bail!("record {label} is not a short template 70"),
            };
            records.push(record.get(start..start.saturating_add(len)).context("truncated record")?.to_vec());
        }
    }
    Ok(records)
}

/// Re-signs a Book 2 table 17 SDAD for other terminal data: keeps its recovered header and
/// dynamic data, replaces its SHA-1.
fn resign(icc_key: &Value, sdad: &[u8], terminal_data: &[u8]) -> Result<Vec<u8>> {
    let n = BigUint::from_bytes_be(&unhex(&icc_key["modulus"])?);
    let d = BigUint::from_bytes_be(&unhex(&icc_key["privateExponent"])?);
    let mut m = be_bytes(&BigUint::from_bytes_be(sdad).modpow(&BigUint::from(3u8), &n), sdad.len())?;
    let hash_at = m.len().checked_sub(21).context("short SDAD")?;
    let digest = Sha1::new()
        .chain_update(m.get(1..hash_at).context("short SDAD")?)
        .chain_update(terminal_data)
        .finalize();
    m.get_mut(hash_at..hash_at.saturating_add(20)).context("short SDAD")?.copy_from_slice(&digest);
    be_bytes(&BigUint::from_bytes_be(&m).modpow(&d, &n), sdad.len())
}

fn be_bytes(n: &BigUint, len: usize) -> Result<Vec<u8>> {
    let bytes = n.to_bytes_be();
    let pad = len.checked_sub(bytes.len()).context("value wider than the modulus")?;
    Ok([vec![0; pad], bytes].concat())
}
