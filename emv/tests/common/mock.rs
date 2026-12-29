use std::collections::HashMap;

use emv::{AMOUNT_AUTHORISED, CURRENCY_CODE, CaKey, CaTable, Card, Challenge, DataObject, OdaExchange, OdaMethod, Received, TransactionData};
use num_bigint::BigUint;
use serde_json::Value;
use sha1::{Digest, Sha1};

const RSA_EXPONENT: u8 = 3;
const RID_BYTE_LEN: usize = 5;
const CA_PUBKEY_INDEX_TAG: [u8; 1] = [0x8F];

const HEADER_BYTE_LEN: usize = 1;
const ICC_DYNAMIC_NUMBER_LENGTH_OFFSET: usize = 4;
const CRYPTOGRAM_INFORMATION_AND_CRYPTOGRAM_BYTE_LEN: usize = 9;
const HASH_BYTE_LEN: usize = 20;
const TRAILER_BYTE_LEN: usize = 1;
const HASH_AND_TRAILER_BYTE_LEN: usize = HASH_BYTE_LEN + TRAILER_BYTE_LEN;

const RECORD_TEMPLATE_TAG: u8 = 0x70;
const BER_LONG_LENGTH_FLAG: u8 = 0x80;
const BER_ONE_LENGTH_BYTE: u8 = BER_LONG_LENGTH_FLAG | 1;
const RESPONSE_TEMPLATE_TAG: u8 = 0x77;
const STATUS_WORD_BYTE_LEN: usize = 2;
const COMMAND_DATA_LENGTH_OFFSET: usize = 4;
const COMMAND_DATA_OFFSET: usize = COMMAND_DATA_LENGTH_OFFSET + 1;
const CDOL1_NONCE_OFFSET: usize = 25;
const CDA_SIGNATURE_TAG_AND_LENGTH: [u8; 4] = [0x9F, 0x4B, BER_ONE_LENGTH_BYTE, 0x90];
const CDA_SIGNATURE_BYTE_LEN: usize = 0x90;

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

pub(crate) struct GenerateAc {
    pub(crate) cdol1_data: Vec<u8>,
    pub(crate) response_template_value: Vec<u8>,
}

impl GenerateAc {
    fn from_tap_json(tap_json: &Value, nonce: &[u8]) -> Option<Self> {
        let exchange = tap_json["exchanges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|exchange| exchange["label"] == "GENERATE AC")?;
        let command = decode_hex(&exchange["command"]);
        let cdol1_data_end = COMMAND_DATA_OFFSET + usize::from(command[COMMAND_DATA_LENGTH_OFFSET]);
        let mut cdol1_data = command[COMMAND_DATA_OFFSET..cdol1_data_end].to_vec();
        cdol1_data[CDOL1_NONCE_OFFSET..CDOL1_NONCE_OFFSET + nonce.len()].copy_from_slice(nonce);
        Some(Self {
            cdol1_data,
            response_template_value: template_value(&decode_hex(&exchange["response"]), RESPONSE_TEMPLATE_TAG),
        })
    }

    fn transaction_data_hash(&self) -> Vec<u8> {
        let signature_offset = self
            .response_template_value
            .windows(CDA_SIGNATURE_TAG_AND_LENGTH.len())
            .position(|window| window == CDA_SIGNATURE_TAG_AND_LENGTH)
            .unwrap();
        let signature_end = signature_offset + CDA_SIGNATURE_TAG_AND_LENGTH.len() + CDA_SIGNATURE_BYTE_LEN;
        Sha1::new()
            .chain_update(&self.cdol1_data)
            .chain_update(&self.response_template_value[..signature_offset])
            .chain_update(&self.response_template_value[signature_end..])
            .finalize()
            .to_vec()
    }
}

pub(crate) struct CardResponses {
    pub(crate) value_by_tag: HashMap<Vec<u8>, Vec<u8>>,
    pub(crate) generate_ac: Option<GenerateAc>,
}

pub(crate) struct MockTap {
    pub(crate) circuit: TestCircuit,
    pub(crate) ca_key: CaKey,
    pub(crate) signed_record_template_values: Vec<Vec<u8>>,
    pub(crate) value_by_tag: HashMap<Vec<u8>, Vec<u8>>,
    pub(crate) generate_ac: Option<GenerateAc>,
}

impl MockTap {
    pub(crate) fn of_circuit(challenge: &Challenge<Received>, circuit: TestCircuit) -> Self {
        Self::of_fixture(challenge, circuit.name())
    }

    pub(crate) fn of_fixture(challenge: &Challenge<Received>, fixture: &str) -> Self {
        Self::altered_before_signing(challenge, fixture, |_| {})
    }

    pub(crate) fn altered_before_signing(challenge: &Challenge<Received>, fixture: &str, alter: impl FnOnce(&mut CardResponses)) -> Self {
        let tap_json = read_json(&format!("{}/fixtures/{fixture}.json", circuits_directory()));
        let value_by_tag = tap_json["elements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|element| (decode_hex(&element["tag"]), decode_hex(&element["value"])))
            .collect();
        let mut responses = CardResponses {
            value_by_tag,
            generate_ac: GenerateAc::from_tap_json(&tap_json, &challenge.nonce()[..]),
        };
        alter(&mut responses);
        let CardResponses { mut value_by_tag, generate_ac } = responses;

        let rid = decode_hex(&tap_json["selectedAid"])[..RID_BYTE_LEN].try_into().unwrap();
        let circuit = TestCircuit::ALL.into_iter().find(|circuit| fixture.starts_with(circuit.name())).unwrap();
        assert_eq!(rid, circuit.rid());
        let ca_key = test_ca_table().lookup(rid, value_by_tag[&CA_PUBKEY_INDEX_TAG[..]][0]).unwrap();

        let terminal_data = match circuit.oda_method() {
            OdaMethod::Fdda => [
                &challenge.nonce()[..],
                &AMOUNT_AUTHORISED,
                &CURRENCY_CODE,
                &value_by_tag[DataObject::CardAuthenticationRelatedData.tag()],
            ]
            .concat(),
            OdaMethod::Cda | OdaMethod::Dda => challenge.nonce().to_vec(),
        };
        let signed_dynamic_app_data = value_by_tag.get_mut(DataObject::SignedDynamicApplicationData.tag()).unwrap();
        *signed_dynamic_app_data = resign(&tap_json["testIccKey"], signed_dynamic_app_data, generate_ac.as_ref(), &terminal_data);

        Self {
            circuit,
            ca_key,
            signed_record_template_values: signed_record_template_values(&tap_json),
            value_by_tag,
            generate_ac,
        }
    }

    pub(crate) fn card(&self) -> emv::Result<Card> {
        let oda_exchange = match self.circuit.oda_method() {
            OdaMethod::Cda => {
                let generate_ac = self.generate_ac.as_ref().unwrap();
                OdaExchange::Cda(TransactionData::new(&generate_ac.cdol1_data, &generate_ac.response_template_value)?)
            }
            OdaMethod::Dda => OdaExchange::Dda,
            OdaMethod::Fdda => OdaExchange::Fdda,
        };
        Card::new(oda_exchange, &self.signed_record_template_values, |object| {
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
            template_values.push(template_value(&decode_hex(&exchange["response"]), RECORD_TEMPLATE_TAG));
        }
    }
    template_values
}

fn template_value(response: &[u8], template_tag: u8) -> Vec<u8> {
    let template = &response[..response.len() - STATUS_WORD_BYTE_LEN];
    assert_eq!(template[0], template_tag);
    let (value_byte_len, value_offset) = match template[1] {
        BER_ONE_LENGTH_BYTE => (usize::from(template[2]), 3),
        byte_len if byte_len < BER_LONG_LENGTH_FLAG => (usize::from(byte_len), 2),
        _ => unimplemented!("template length form"),
    };
    template[value_offset..value_offset + value_byte_len].to_vec()
}

fn resign(icc_key: &Value, signed_dynamic_app_data: &[u8], generate_ac: Option<&GenerateAc>, terminal_data: &[u8]) -> Vec<u8> {
    let modulus = BigUint::from_bytes_be(&decode_hex(&icc_key["modulus"]));
    let private_exponent = BigUint::from_bytes_be(&decode_hex(&icc_key["privateExponent"]));
    let raise = |base: &[u8], exponent: &BigUint| padded_be_bytes(&BigUint::from_bytes_be(base).modpow(exponent, &modulus), signed_dynamic_app_data.len());

    let mut block = raise(signed_dynamic_app_data, &BigUint::from(RSA_EXPONENT));
    if let Some(generate_ac) = generate_ac {
        let transaction_data_hash_offset =
            ICC_DYNAMIC_NUMBER_LENGTH_OFFSET + 1 + usize::from(block[ICC_DYNAMIC_NUMBER_LENGTH_OFFSET]) + CRYPTOGRAM_INFORMATION_AND_CRYPTOGRAM_BYTE_LEN;
        block[transaction_data_hash_offset..transaction_data_hash_offset + HASH_BYTE_LEN].copy_from_slice(&generate_ac.transaction_data_hash());
    }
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
