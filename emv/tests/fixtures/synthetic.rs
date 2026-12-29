use std::{iter, path::Path};

use emv::{FDDA_AMOUNT_AUTHORISED, FDDA_CURRENCY_CODE, OdaMethod};
use serde::Serialize;

use crate::{
    GENERATOR, Rng, SEED,
    ca_table::TEST_CA_KEY_INDEX,
    card_profile::{CardProfile, SignedRecord},
    circuit_global,
    layout::{
        AIP_TAG_LIST, AMOUNT_AUTHORISED_BYTE_LEN, BER_LONG_LENGTH_FLAG, BER_ONE_LENGTH_BYTE, BIN_DIGIT_COUNT, CARD_AUTH_RELATED_DATA_MAX_BYTE_LEN,
        CARD_AUTH_RELATED_DATA_MIN_BYTE_LEN, DECIMAL_BASE, ENVELOPE_BYTE_LEN, ICC_CERT_FORMAT, ISSUER_CERT_FORMAT, ISSUER_ID_BYTE_LEN, LE_ANY, NIBBLE_PAD,
        NIBBLES_PER_BYTE, NONCE_BYTE_LEN, P2_RECORD_NUMBER, PAD_BYTE, PAN_BYTE_LEN, READ_RECORD_CLA, READ_RECORD_INS, RECORD_TEMPLATE_TAG, RSA_ALGORITHM_ID,
        RSA_EXPONENT, SERIAL_BYTE_LEN, SFI_BIT_OFFSET, SHA1_ALGORITHM_ID, STATUS_WORD_SUCCESS,
    },
    pretty_json, random_bytes,
    rsa::RsaKey,
};

const CERT_EXPIRY_MMYY: [u8; 2] = [0x12, 0x49];
const EXPONENT_BYTE_LEN: u8 = 1;

const TRANSACTION_COUNTER_BYTE_LEN: usize = 2;
const ICC_DYNAMIC_NUMBER_BYTE_LEN: usize = 8;
const ARQC_CRYPTOGRAM_INFORMATION: u8 = 0x80;
const APPLICATION_CRYPTOGRAM_BYTE_LEN: usize = 8;
const TRANSACTION_DATA_HASH_BYTE_LEN: usize = 20;
const ISSUER_APPLICATION_DATA_BYTE_LEN: usize = 18;
const FDDA_VERSION: u8 = 0x01;
const CARD_RANDOM_BYTE_LEN: usize = 4;
const CARD_TRANSACTION_QUALIFIERS_BYTE_LEN: usize = 2;
const VISA_PDOL: &str = "9F66049F02069F03069F1A0295055F2A029A039C019F3704";

const FROM_SELECT: &str = "SELECT AID";
const FROM_GET_PROCESSING_OPTIONS: &str = "GPO";
const FROM_READ_RECORD: &str = "READ RECORD";
const FROM_GENERATE_AC: &str = "GENERATE AC";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TapJson {
    synthetic: bool,
    notes: String,
    selected_aid: &'static str,
    aip: String,
    afl: [AflEntry; 1],
    terminal: Terminal,
    exchanges: Vec<Exchange>,
    elements: Vec<Element>,
    test_icc_key: TestIccKey,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AflEntry {
    sfi: u8,
    first: u8,
    last: u8,
    oda_records: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Terminal {
    ttq: [u8; 4],
    country_code: [u8; 2],
    currency_code: [u8; 2],
    amount_authorised: [u8; AMOUNT_AUTHORISED_BYTE_LEN],
    nonce: Vec<u8>,
}

#[derive(Serialize)]
struct Exchange {
    label: String,
    command: String,
    response: String,
    sw: String,
    ok: bool,
}

#[derive(Serialize)]
struct Element {
    tag: &'static str,
    value: String,
    length: usize,
    source: &'static str,
}

impl Element {
    fn new(tag: &'static str, value: &[u8], source: &'static str) -> Self {
        Self {
            tag,
            value: const_hex::encode_upper(value),
            length: value.len(),
            source,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TestIccKey {
    modulus: String,
    private_exponent: String,
}

pub(crate) struct SyntheticTap {
    tap_json: TapJson,
    pan: String,
    icc_modulus: Vec<u8>,
    static_data: Vec<u8>,
    fdda_length_bounds: Vec<FddaLengthBound>,
    dda_signature_of_cda_card: Option<Vec<u8>>,
}

impl SyntheticTap {
    pub(crate) fn generate(profile: &CardProfile, package_directory: &Path, ca_key: &RsaKey, rng: &mut Rng) -> Self {
        let issuer_key = RsaKey::generate(circuit_global(package_directory, "ISSUER_PUBKEY_BIT_LEN"), rng);
        let icc_key = RsaKey::generate(circuit_global(package_directory, "ICC_PUBKEY_BIT_LEN"), rng);
        let pan = with_luhn_check_digit(profile.pan_without_check_digit);
        let packed_pan = const_hex::decode(&pan).unwrap();

        let issuer_certificate = CertificateContents {
            format: ISSUER_CERT_FORMAT,
            owner_id: &padded_packed_digits(&pan[..BIN_DIGIT_COUNT], ISSUER_ID_BYTE_LEN),
            owner_key: &issuer_key,
            static_data: &[],
        }
        .sign_with(ca_key, rng);

        let record_reads = profile.signed_record.as_ref().map_or_else(RecordReads::without_signed_record, |record| {
            RecordReads::of_signed_record(record, &packed_pan, rng)
        });
        let static_data = match &record_reads.signed_template_value {
            Some(template_value) => [&template_value[..], &profile.application_interchange_profile].concat(),
            None => Vec::new(),
        };

        let icc_certificate = CertificateContents {
            format: ICC_CERT_FORMAT,
            owner_id: &padded_packed_digits(&pan, PAN_BYTE_LEN),
            owner_key: &icc_key,
            static_data: &static_data,
        }
        .sign_with(&issuer_key, rng);

        let terminal = Terminal {
            ttq: [0x36, 0x00, 0x40, 0x00],
            country_code: [0x08, 0x40],
            currency_code: FDDA_CURRENCY_CODE,
            amount_authorised: FDDA_AMOUNT_AUTHORISED,
            nonce: random_bytes(rng, NONCE_BYTE_LEN),
        };
        let dynamic_data = DynamicData::generate(profile, &terminal, rng);

        let mut elements = vec![
            Element::new("82", &profile.application_interchange_profile, FROM_GET_PROCESSING_OPTIONS),
            Element::new("8F", &[TEST_CA_KEY_INDEX], FROM_READ_RECORD),
            Element::new("90", &issuer_certificate.certificate, FROM_READ_RECORD),
            Element::new("9F32", &[RSA_EXPONENT], FROM_READ_RECORD),
            Element::new("9F46", &icc_certificate.certificate, FROM_READ_RECORD),
            Element::new("9F47", &[RSA_EXPONENT], FROM_READ_RECORD),
            Element::new("5A", &packed_pan, FROM_READ_RECORD),
        ];
        if !issuer_certificate.key_remainder.is_empty() {
            elements.push(Element::new("92", &issuer_certificate.key_remainder, FROM_READ_RECORD));
        }
        if !icc_certificate.key_remainder.is_empty() {
            elements.push(Element::new("9F48", &icc_certificate.key_remainder, FROM_READ_RECORD));
        }
        let sign = |card_auth_related_data: &[u8]| dynamic_data.sign(&icc_key, profile.dynamic_signature_format, card_auth_related_data);
        elements.extend(dynamic_data.elements(profile));
        elements.push(Element::new(
            "9F4B",
            &sign(&dynamic_data.card_auth_related_data),
            profile.dynamic_signature_source,
        ));

        let fdda_length_bounds = match profile.oda_method {
            OdaMethod::Fdda => [
                ("SHORTEST", CARD_AUTH_RELATED_DATA_MIN_BYTE_LEN),
                ("LONGEST", CARD_AUTH_RELATED_DATA_MAX_BYTE_LEN),
            ]
            .map(|(name, byte_len)| FddaLengthBound::new(name, byte_len, &dynamic_data.card_auth_related_data, sign))
            .into(),
            OdaMethod::Cda | OdaMethod::Dda => Vec::new(),
        };
        let dda_signature_of_cda_card = match profile.oda_method {
            OdaMethod::Cda => Some(
                dynamic_data
                    .without_application_cryptogram()
                    .sign(&icc_key, profile.dynamic_signature_format, &[]),
            ),
            OdaMethod::Dda | OdaMethod::Fdda => None,
        };

        Self {
            tap_json: TapJson {
                synthetic: true,
                notes: format!(
                    "Synthetic {} tap from {GENERATOR} (seed {SEED}). Test CA key, fake PAN; no real card data.",
                    profile.fixture_name
                ),
                selected_aid: profile.application_id,
                aip: const_hex::encode_upper(profile.application_interchange_profile),
                afl: [record_reads.afl_entry],
                terminal,
                exchanges: record_reads.exchanges,
                elements,
                test_icc_key: TestIccKey {
                    modulus: const_hex::encode_upper(icc_key.modulus()),
                    private_exponent: const_hex::encode_upper(icc_key.private_exponent()),
                },
            },
            pan,
            icc_modulus: icc_key.modulus(),
            static_data,
            fdda_length_bounds,
            dda_signature_of_cda_card,
        }
    }

    pub(crate) fn to_json(&self) -> String {
        pretty_json(&self.tap_json)
    }

    pub(crate) fn nonce(&self) -> &[u8] {
        &self.tap_json.terminal.nonce
    }

    pub(crate) fn pan(&self) -> &str {
        &self.pan
    }

    pub(crate) fn icc_modulus(&self) -> &[u8] {
        &self.icc_modulus
    }

    pub(crate) fn static_data(&self) -> &[u8] {
        &self.static_data
    }

    pub(crate) fn fdda_length_bounds(&self) -> &[FddaLengthBound] {
        &self.fdda_length_bounds
    }

    pub(crate) fn dda_signature_of_cda_card(&self) -> Option<&[u8]> {
        self.dda_signature_of_cda_card.as_deref()
    }

    pub(crate) fn value_or_empty(&self, tag: &str) -> Vec<u8> {
        self.tap_json
            .elements
            .iter()
            .find(|element| element.tag == tag)
            .map(|element| const_hex::decode(&element.value).unwrap())
            .unwrap_or_default()
    }
}

pub(crate) struct FddaLengthBound {
    pub(crate) name: &'static str,
    pub(crate) card_auth_related_data: Vec<u8>,
    pub(crate) signed_dynamic_app_data: Vec<u8>,
}

impl FddaLengthBound {
    fn new(name: &'static str, byte_len: usize, card_auth_related_data: &[u8], sign: impl Fn(&[u8]) -> Vec<u8>) -> Self {
        let mut resized = card_auth_related_data.to_vec();
        resized.resize(byte_len, PAD_BYTE);
        Self {
            name,
            signed_dynamic_app_data: sign(&resized),
            card_auth_related_data: resized,
        }
    }
}

struct RecordReads {
    afl_entry: AflEntry,
    exchanges: Vec<Exchange>,
    signed_template_value: Option<Vec<u8>>,
}

impl RecordReads {
    fn without_signed_record() -> Self {
        Self {
            afl_entry: AflEntry {
                sfi: 1,
                first: 1,
                last: 1,
                oda_records: 0,
            },
            exchanges: Vec::new(),
            signed_template_value: None,
        }
    }

    fn of_signed_record(record: &SignedRecord, packed_pan: &[u8], rng: &mut Rng) -> Self {
        let template_value = record.template_value(packed_pan, rng);
        let command = [
            READ_RECORD_CLA,
            READ_RECORD_INS,
            record.number,
            record.sfi << SFI_BIT_OFFSET | P2_RECORD_NUMBER,
            LE_ANY,
        ];
        let response = [ber_tlv(&[RECORD_TEMPLATE_TAG], &template_value), STATUS_WORD_SUCCESS.to_vec()].concat();
        Self {
            afl_entry: AflEntry {
                sfi: record.sfi,
                first: record.number,
                last: record.number,
                oda_records: 1,
            },
            exchanges: vec![Exchange {
                label: format!("READ RECORD sfi={} rec={}", record.sfi, record.number),
                command: const_hex::encode_upper(command),
                response: const_hex::encode_upper(response),
                sw: const_hex::encode_upper(STATUS_WORD_SUCCESS),
                ok: true,
            }],
            signed_template_value: Some(template_value),
        }
    }
}

struct CertificateContents<'owner> {
    format: u8,
    owner_id: &'owner [u8],
    owner_key: &'owner RsaKey,
    static_data: &'owner [u8],
}

struct SignedCertificate {
    certificate: Vec<u8>,
    key_remainder: Vec<u8>,
}

impl CertificateContents<'_> {
    fn sign_with(&self, signer: &RsaKey, rng: &mut Rng) -> SignedCertificate {
        let modulus = self.owner_key.modulus();
        let fields = [
            &[self.format][..],
            self.owner_id,
            &CERT_EXPIRY_MMYY,
            &random_bytes(rng, SERIAL_BYTE_LEN),
            &[SHA1_ALGORITHM_ID, RSA_ALGORITHM_ID, one_byte_len(&modulus), EXPONENT_BYTE_LEN],
        ]
        .concat();
        let space_for_key = signer.byte_len() - ENVELOPE_BYTE_LEN - fields.len();
        let (signed_key_part, key_remainder) = modulus.split_at(space_for_key.min(modulus.len()));
        let mut recoverable_body = [&fields[..], signed_key_part].concat();
        recoverable_body.resize(signer.byte_len() - ENVELOPE_BYTE_LEN, PAD_BYTE);

        SignedCertificate {
            certificate: signer.sign(&recoverable_body, &[key_remainder, &[RSA_EXPONENT], self.static_data].concat()),
            key_remainder: key_remainder.to_vec(),
        }
    }
}

struct DynamicData {
    card_dynamic_number: Vec<u8>,
    application_cryptogram: Option<ApplicationCryptogram>,
    terminal_data: Vec<u8>,
    card_auth_related_data: Vec<u8>,
}

struct ApplicationCryptogram {
    transaction_counter: Vec<u8>,
    cryptogram: Vec<u8>,
    transaction_data_hash: Vec<u8>,
    issuer_application_data: Vec<u8>,
}

impl ApplicationCryptogram {
    fn generate(rng: &mut Rng) -> Self {
        Self {
            transaction_counter: random_bytes(rng, TRANSACTION_COUNTER_BYTE_LEN),
            cryptogram: random_bytes(rng, APPLICATION_CRYPTOGRAM_BYTE_LEN),
            transaction_data_hash: random_bytes(rng, TRANSACTION_DATA_HASH_BYTE_LEN),
            issuer_application_data: random_bytes(rng, ISSUER_APPLICATION_DATA_BYTE_LEN),
        }
    }

    fn signed_bytes(&self) -> Vec<u8> {
        [&[ARQC_CRYPTOGRAM_INFORMATION][..], &self.cryptogram, &self.transaction_data_hash].concat()
    }
}

impl DynamicData {
    fn generate(profile: &CardProfile, terminal: &Terminal, rng: &mut Rng) -> Self {
        match profile.oda_method {
            OdaMethod::Fdda => Self {
                card_dynamic_number: random_bytes(rng, TRANSACTION_COUNTER_BYTE_LEN),
                application_cryptogram: None,
                terminal_data: [&terminal.nonce[..], &terminal.amount_authorised, &terminal.currency_code].concat(),
                card_auth_related_data: [
                    &[FDDA_VERSION][..],
                    &random_bytes(rng, CARD_RANDOM_BYTE_LEN),
                    &[0; CARD_TRANSACTION_QUALIFIERS_BYTE_LEN],
                ]
                .concat(),
            },
            OdaMethod::Cda => Self {
                card_dynamic_number: random_bytes(rng, ICC_DYNAMIC_NUMBER_BYTE_LEN),
                application_cryptogram: Some(ApplicationCryptogram::generate(rng)),
                terminal_data: terminal.nonce.clone(),
                card_auth_related_data: Vec::new(),
            },
            OdaMethod::Dda => Self {
                card_dynamic_number: random_bytes(rng, ICC_DYNAMIC_NUMBER_BYTE_LEN),
                application_cryptogram: None,
                terminal_data: terminal.nonce.clone(),
                card_auth_related_data: Vec::new(),
            },
        }
    }

    fn without_application_cryptogram(&self) -> Self {
        Self {
            card_dynamic_number: self.card_dynamic_number.clone(),
            application_cryptogram: None,
            terminal_data: self.terminal_data.clone(),
            card_auth_related_data: self.card_auth_related_data.clone(),
        }
    }

    fn elements(&self, profile: &CardProfile) -> Vec<Element> {
        let mut elements = match profile.oda_method {
            OdaMethod::Fdda => vec![
                Element::new("9F38", &const_hex::decode(VISA_PDOL).unwrap(), FROM_SELECT),
                Element::new("9F69", &self.card_auth_related_data, FROM_GET_PROCESSING_OPTIONS),
                Element::new("9F36", &self.card_dynamic_number, FROM_GET_PROCESSING_OPTIONS),
            ],
            OdaMethod::Cda | OdaMethod::Dda => Vec::new(),
        };
        if let Some(application_cryptogram) = &self.application_cryptogram {
            elements.push(Element::new("9F27", &[ARQC_CRYPTOGRAM_INFORMATION], FROM_GENERATE_AC));
            elements.push(Element::new("9F36", &application_cryptogram.transaction_counter, FROM_GENERATE_AC));
            elements.push(Element::new("9F10", &application_cryptogram.issuer_application_data, FROM_GENERATE_AC));
        }
        if profile.signed_record.is_some() {
            elements.push(Element::new("9F4A", &AIP_TAG_LIST, FROM_READ_RECORD));
        }
        elements
    }

    fn sign(&self, icc_key: &RsaKey, signature_format: u8, card_auth_related_data: &[u8]) -> Vec<u8> {
        let cryptogram_bytes = self.application_cryptogram.as_ref().map_or_else(Vec::new, ApplicationCryptogram::signed_bytes);
        let icc_dynamic_data = [&[one_byte_len(&self.card_dynamic_number)][..], &self.card_dynamic_number, &cryptogram_bytes].concat();
        let mut recoverable_body = [&[signature_format, SHA1_ALGORITHM_ID, one_byte_len(&icc_dynamic_data)][..], &icc_dynamic_data].concat();
        recoverable_body.resize(icc_key.byte_len() - ENVELOPE_BYTE_LEN, PAD_BYTE);
        icc_key.sign(&recoverable_body, &[&self.terminal_data, card_auth_related_data].concat())
    }
}

fn with_luhn_check_digit(digits: &str) -> String {
    let sum: u32 = digits
        .chars()
        .rev()
        .enumerate()
        .map(|(index, character)| {
            let digit = character.to_digit(DECIMAL_BASE).unwrap();
            let weighted = if index % 2 == 0 { digit * 2 } else { digit };
            weighted / DECIMAL_BASE + weighted % DECIMAL_BASE
        })
        .sum();
    let check_digit = (DECIMAL_BASE - sum % DECIMAL_BASE) % DECIMAL_BASE;
    format!("{digits}{check_digit}")
}

fn padded_packed_digits(digits: &str, byte_len: usize) -> Vec<u8> {
    let nibbles: String = digits.chars().chain(iter::repeat(NIBBLE_PAD)).take(byte_len * NIBBLES_PER_BYTE).collect();
    const_hex::decode(nibbles).unwrap()
}

pub(crate) fn ber_tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let length = if value.len() < usize::from(BER_LONG_LENGTH_FLAG) {
        vec![one_byte_len(value)]
    } else {
        vec![BER_ONE_LENGTH_BYTE, one_byte_len(value)]
    };
    [tag, &length, value].concat()
}

fn one_byte_len(bytes: &[u8]) -> u8 {
    u8::try_from(bytes.len()).unwrap()
}
