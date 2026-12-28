use std::collections::HashMap;

use emv::{CaKey, CaTable, Card, Challenge, DataObject, FDDA_AMOUNT_AUTHORISED, FDDA_CURRENCY_CODE, OdaMethod, Received};
use num_bigint::BigUint;
use serde_json::Value;
use sha1::{Digest, Sha1};

const RSA_EXPONENT: u8 = 3;
const RID_BYTE_LEN: usize = 5;
const CA_PUBKEY_INDEX_TAG: [u8; 1] = [0x8F];

const HEADER_BYTE_LEN: usize = 1;
const HASH_BYTE_LEN: usize = 20;
const TRAILER_BYTE_LEN: usize = 1;
const HASH_AND_TRAILER_BYTE_LEN: usize = HASH_BYTE_LEN + TRAILER_BYTE_LEN;

const RECORD_TEMPLATE_TAG: u8 = 0x70;
const BER_LONG_LENGTH_FLAG: u8 = 0x80;
const BER_ONE_LENGTH_BYTE: u8 = BER_LONG_LENGTH_FLAG | 1;
const STATUS_WORD_BYTE_LEN: usize = 2;

pub(crate) fn circuits_directory() -> String {
    std::env::var("ZKEMV_CIRCUITS").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../circuits").to_owned())
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum TestCircuit {
    VisaFdda,
    MastercardDda,
    MastercardCda,
}

impl TestCircuit {
    pub(crate) const ALL: [Self; 3] = [Self::VisaFdda, Self::MastercardDda, Self::MastercardCda];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::VisaFdda => "visa_fdda",
            Self::MastercardDda => "mastercard_dda",
            Self::MastercardCda => "mastercard_cda",
        }
    }

    pub(crate) const fn oda_method(self) -> OdaMethod {
        match self {
            Self::VisaFdda => OdaMethod::Fdda,
            Self::MastercardDda => OdaMethod::Dda,
            Self::MastercardCda => OdaMethod::Cda,
        }
    }

    pub(crate) const fn rid(self) -> [u8; RID_BYTE_LEN] {
        match self {
            Self::VisaFdda => [0xA0, 0x00, 0x00, 0x00, 0x03],
            Self::MastercardDda | Self::MastercardCda => [0xA0, 0x00, 0x00, 0x00, 0x04],
        }
    }
}

pub(crate) fn compiled_circuit_json(circuit: TestCircuit) -> Vec<u8> {
    let path = format!("{}/target/{}.json", circuits_directory(), circuit.name());
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}; run `nargo compile --workspace` in circuits/"))
}

pub(crate) fn read_json(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap_or_else(|error| panic!("{path}: {error}"))).unwrap()
}

pub(crate) fn decode_hex(value: &Value) -> Vec<u8> {
    const_hex::decode(value.as_str().unwrap()).unwrap()
}

pub(crate) fn test_ca_keys_json() -> Value {
    read_json(&format!("{}/fixtures/test-ca-keys.json", circuits_directory()))
}

pub(crate) fn test_ca_table() -> CaTable {
    CaTable::from_json(test_ca_keys_json().to_string().as_bytes()).unwrap()
}

pub(crate) struct MockTap {
    pub(crate) circuit: TestCircuit,
    pub(crate) ca_key: CaKey,
    pub(crate) signed_record_template_values: Vec<Vec<u8>>,
    pub(crate) value_by_tag: HashMap<Vec<u8>, Vec<u8>>,
}

impl MockTap {
    pub(crate) fn of_circuit(challenge: &Challenge<Received>, circuit: TestCircuit) -> Self {
        Self::of_fixture(challenge, circuit.name())
    }

    pub(crate) fn of_fixture(challenge: &Challenge<Received>, fixture: &str) -> Self {
        Self::altered_before_signing(challenge, fixture, |_| {})
    }

    pub(crate) fn altered_before_signing(challenge: &Challenge<Received>, fixture: &str, alter: impl FnOnce(&mut HashMap<Vec<u8>, Vec<u8>>)) -> Self {
        let tap_json = read_json(&format!("{}/fixtures/{fixture}.json", circuits_directory()));
        let mut value_by_tag: HashMap<Vec<u8>, Vec<u8>> = tap_json["elements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|element| (decode_hex(&element["tag"]), decode_hex(&element["value"])))
            .collect();
        alter(&mut value_by_tag);

        let rid = decode_hex(&tap_json["selectedAid"])[..RID_BYTE_LEN].try_into().unwrap();
        let circuit = TestCircuit::ALL.into_iter().find(|circuit| fixture.starts_with(circuit.name())).unwrap();
        assert_eq!(rid, circuit.rid());
        let ca_key = test_ca_table().lookup(rid, value_by_tag[&CA_PUBKEY_INDEX_TAG[..]][0]).unwrap();

        let terminal_data = match circuit.oda_method() {
            OdaMethod::Fdda => [
                &challenge.nonce()[..],
                &FDDA_AMOUNT_AUTHORISED,
                &FDDA_CURRENCY_CODE,
                &value_by_tag[DataObject::CardAuthenticationRelatedData.tag()],
            ]
            .concat(),
            OdaMethod::Cda | OdaMethod::Dda => challenge.nonce().to_vec(),
        };
        let signed_dynamic_app_data = value_by_tag.get_mut(DataObject::SignedDynamicApplicationData.tag()).unwrap();
        *signed_dynamic_app_data = resign(&tap_json["testIccKey"], signed_dynamic_app_data, &terminal_data);

        Self {
            circuit,
            ca_key,
            signed_record_template_values: signed_record_template_values(&tap_json),
            value_by_tag,
        }
    }

    pub(crate) fn card(&self) -> emv::Result<Card> {
        Card::new(self.circuit.oda_method(), &self.signed_record_template_values, |object| {
            self.value_by_tag.get(object.tag()).cloned()
        })
    }
}

fn signed_record_template_values(tap_json: &Value) -> Vec<Vec<u8>> {
    let mut template_values = Vec::new();
    for afl_entry in tap_json["afl"].as_array().unwrap() {
        let sfi = afl_entry["sfi"].as_u64().unwrap();
        let first_record_number = afl_entry["first"].as_u64().unwrap();
        let signed_record_count = afl_entry["odaRecords"].as_u64().unwrap();
        for record_number in first_record_number..first_record_number + signed_record_count {
            let label = format!("sfi={sfi} rec={record_number}");
            let exchange = tap_json["exchanges"]
                .as_array()
                .unwrap()
                .iter()
                .find(|exchange| exchange["label"].as_str().unwrap().contains(&label))
                .unwrap();
            let response = decode_hex(&exchange["response"]);
            let record = &response[..response.len() - STATUS_WORD_BYTE_LEN];
            assert_eq!(record[0], RECORD_TEMPLATE_TAG);
            let (value_byte_len, value_offset) = match record[1] {
                BER_ONE_LENGTH_BYTE => (usize::from(record[2]), 3),
                byte_len if byte_len < BER_LONG_LENGTH_FLAG => (usize::from(byte_len), 2),
                _ => unimplemented!("record length form"),
            };
            template_values.push(record[value_offset..value_offset + value_byte_len].to_vec());
        }
    }
    template_values
}

fn resign(icc_key: &Value, signed_dynamic_app_data: &[u8], terminal_data: &[u8]) -> Vec<u8> {
    let modulus = BigUint::from_bytes_be(&decode_hex(&icc_key["modulus"]));
    let private_exponent = BigUint::from_bytes_be(&decode_hex(&icc_key["privateExponent"]));
    let raise = |base: &[u8], exponent: &BigUint| padded_be_bytes(&BigUint::from_bytes_be(base).modpow(exponent, &modulus), signed_dynamic_app_data.len());

    let mut block = raise(signed_dynamic_app_data, &BigUint::from(RSA_EXPONENT));
    let hash_offset = block.len() - HASH_AND_TRAILER_BYTE_LEN;
    let digest = Sha1::new()
        .chain_update(&block[HEADER_BYTE_LEN..hash_offset])
        .chain_update(terminal_data)
        .finalize();
    block[hash_offset..hash_offset + HASH_BYTE_LEN].copy_from_slice(&digest);
    raise(&block, &private_exponent)
}

fn padded_be_bytes(number: &BigUint, byte_len: usize) -> Vec<u8> {
    let bytes = number.to_bytes_be();
    [vec![0; byte_len - bytes.len()], bytes].concat()
}
