use std::sync::OnceLock;

use emv::{
    BinTable, BrandCode, CaKey, CaTable, Card, CardType, Challenge, CompiledCircuit, Context, CountryCode, DataObject, DisclosedAttributes, Error, Issued,
    Nullifier, Proof, ProvingKey, Received, RequestedAttributes, Result, Scheme, Verified, VerifyingKey, YearMonth,
};
use provekit_common::{FieldElement, NoirProof, file};
use serde_json::json;
use sha1::{Digest, Sha1};

mod common;
use common::{
    mock::{self, MockTap, circuit_name},
    session::{ORIGIN, issue, issue_in_month, receive, receive_at, today},
};

const VISA_WITH_STATIC_DATA_FIXTURE: &str = "visa_fdda_oda";
const TEST_CA_KEY_INDEX: u8 = 0xEE;
const OTHER_VISA_CA_KEY_INDEX: u8 = 0x09;
const EXPIRING_MASTERCARD_CA_KEY_INDEX: u8 = 0x06;
const UNSUPPORTED_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x00, 0x29];

const FIRST_NONCE_BYTE_OFFSET: usize = 0;
const NONCE_BYTE_LEN: usize = 4;
const LAST_NONCE_BYTE_OFFSET: usize = NONCE_BYTE_LEN - 1;
const YEAR_OFFSET: usize = NONCE_BYTE_LEN;
const MONTH_OFFSET: usize = YEAR_OFFSET + 1;
const ATTRIBUTES_BYTE_LEN: usize = 1;
const BIN_ROOT_BYTE_LEN: usize = 32;

const CA_MODULUS_LIMB_COUNT: usize = 17;
const BIN_ROOT_INPUT_COUNT: usize = 1;
const NONCE_INPUT_OFFSET: usize = CA_MODULUS_LIMB_COUNT + BIN_ROOT_INPUT_COUNT;
const CIRCUIT_OUTPUT_COUNT: usize = 5;

const STATIC_DATA_MAX_BYTE_LEN: usize = 256;

struct PerScheme<Value> {
    visa: OnceLock<Value>,
    mastercard: OnceLock<Value>,
}

impl<Value> PerScheme<Value> {
    const fn new() -> Self {
        Self {
            visa: OnceLock::new(),
            mastercard: OnceLock::new(),
        }
    }

    fn get_or_init(&self, scheme: Scheme, init: impl FnOnce() -> Value) -> &Value {
        match scheme {
            Scheme::VisaFdda => &self.visa,
            Scheme::MastercardDda => &self.mastercard,
        }
        .get_or_init(init)
    }
}

struct CircuitKeys {
    proving_key: ProvingKey,
    verifying_key: VerifyingKey,
}

impl CircuitKeys {
    fn of(scheme: Scheme) -> &'static Self {
        static KEYS: PerScheme<CircuitKeys> = PerScheme::new();
        KEYS.get_or_init(scheme, || {
            let (proving_key, verifying_key) = CompiledCircuit::from_nargo_json(&mock::compiled_circuit_json(scheme))
                .unwrap()
                .prepare()
                .unwrap();

            let deserialized = Self {
                proving_key: ProvingKey::from_bytes(&proving_key.to_bytes().unwrap()).unwrap(),
                verifying_key: VerifyingKey::from_bytes(&verifying_key.to_bytes().unwrap()).unwrap(),
            };
            assert_eq!(deserialized.proving_key.scheme(), scheme);
            assert_eq!(deserialized.verifying_key.scheme(), scheme);
            deserialized
        })
    }
}

struct StaleProof {
    challenge: Challenge<Received>,
    proof: Proof,
}

impl StaleProof {
    fn of(scheme: Scheme) -> &'static Self {
        static PROOFS: PerScheme<StaleProof> = PerScheme::new();
        PROOFS.get_or_init(scheme, || {
            let challenge = receive(&issue());
            let proof = prove(&challenge, scheme).unwrap();
            Self { challenge, proof }
        })
    }
}

fn bin_table_json() -> Vec<u8> {
    let path = format!("{}/fixtures/bin-table.json", mock::circuits_directory());
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn bin_table() -> &'static BinTable {
    static TABLE: OnceLock<BinTable> = OnceLock::new();
    TABLE.get_or_init(|| BinTable::from_json(&bin_table_json()).unwrap())
}

fn bin_table_without_the_visa_range() -> BinTable {
    let mut table: serde_json::Value = serde_json::from_slice(&bin_table_json()).unwrap();
    table["ranges"].as_array_mut().unwrap().remove(0);
    table["tree"].as_object_mut().unwrap().remove("root");
    BinTable::from_json(table.to_string().as_bytes()).unwrap()
}

fn published_ca_table() -> CaTable {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../resources/data/certificate-authority-public-keys.json");
    CaTable::from_json(&std::fs::read(path).unwrap()).unwrap()
}

fn published_ca_key(scheme: Scheme, index: u8) -> CaKey {
    published_ca_table().lookup(scheme.rid(), index).unwrap()
}

fn test_ca_key(scheme: Scheme) -> CaKey {
    mock::test_ca_table().lookup(scheme.rid(), TEST_CA_KEY_INDEX).unwrap()
}

fn test_card(challenge: &Challenge<Received>, scheme: Scheme) -> Card {
    MockTap::of_scheme(challenge, scheme).card().unwrap()
}

fn fixture_icc_modulus(fixture: &str) -> Vec<u8> {
    let path = format!("{}/fixtures/{fixture}.json", mock::circuits_directory());
    mock::decode_hex(&mock::read_json(&path)["testIccKey"]["modulus"])
}

fn issue_in_context(name: &str) -> Challenge<Issued> {
    issue().with_context(Context::try_from(name).unwrap())
}

fn issue_requesting(attributes: RequestedAttributes) -> Challenge<Issued> {
    issue().request_attributes(bin_table().root(), attributes)
}

fn prove(challenge: &Challenge<Received>, scheme: Scheme) -> Result<Proof> {
    let card = test_card(challenge, scheme);
    let proof = CircuitKeys::of(scheme)
        .proving_key
        .prove(challenge, &test_ca_key(scheme), &card, Some(bin_table()))?;
    Proof::from_bytes(&proof.to_bytes()?)
}

fn prove_tap_without_bin_table(challenge: &Challenge<Received>, tap: &MockTap) -> Result<Proof> {
    CircuitKeys::of(tap.ca_key.scheme())
        .proving_key
        .prove(challenge, &tap.ca_key, &tap.card().unwrap(), None)
}

fn verify(issued: Challenge<Issued>, scheme: Scheme, proof: &Proof) -> Result<Verified> {
    let ca_key = mock::trusted_ca_table(scheme).lookup_by_proof(proof)?;
    CircuitKeys::of(scheme).verifying_key.verify(issued, &ca_key, proof)
}

fn prove_and_verify(issued: Challenge<Issued>, scheme: Scheme) -> Verified {
    let proof = prove(&receive(&issued), scheme).unwrap();
    verify(issued, scheme, &proof).unwrap()
}

fn nullifier_from_proof(issued: Challenge<Issued>, scheme: Scheme) -> Nullifier {
    prove_and_verify(issued, scheme).nullifier
}

fn forged(proof: &Proof, alter_public_inputs: impl FnOnce(&mut [FieldElement])) -> Proof {
    let mut forged: NoirProof = file::deserialize(&proof.to_bytes().unwrap()).unwrap();
    alter_public_inputs(&mut forged.public_inputs.0);
    Proof::from_bytes(&file::serialize(&forged).unwrap()).unwrap()
}

#[test]
fn fresh_challenge_proves_and_verifies() {
    for scheme in Scheme::ALL {
        prove_and_verify(issue(), scheme);
    }
}

#[test]
fn visa_card_with_static_data_proves_and_verifies() {
    let issued = issue_requesting(RequestedAttributes::ALL);
    let expected_nullifier = issued.nullifier_of(&fixture_icc_modulus(VISA_WITH_STATIC_DATA_FIXTURE)).unwrap();
    let received = receive(&issued);
    let tap = MockTap::of_fixture(&received, VISA_WITH_STATIC_DATA_FIXTURE);
    assert!(!tap.signed_record_template_values.concat().is_empty());

    let proof = CircuitKeys::of(Scheme::VisaFdda)
        .proving_key
        .prove(&received, &tap.ca_key, &tap.card().unwrap(), Some(bin_table()))
        .unwrap();
    let verified = verify(issued, Scheme::VisaFdda, &proof).unwrap();
    assert_eq!(verified.nullifier, expected_nullifier);
    assert_eq!(
        verified.disclosed_attributes,
        DisclosedAttributes {
            numeric_country_code: CountryCode::from_u16(997),
            card_type: Some(CardType::Debit),
            brand_code: BrandCode::from_u8(2),
            commercial: Some(false),
        }
    );
}

#[test]
fn nullifier_is_the_cards_at_the_origin_and_context() {
    for scheme in Scheme::ALL {
        for issued in [issue(), issue_in_context("poll-a")] {
            let expected = issued.nullifier_of(&fixture_icc_modulus(circuit_name(scheme))).unwrap();
            assert_eq!(nullifier_from_proof(issued, scheme), expected);
        }
    }
}

#[test]
fn nullifier_repeats_only_within_a_context() {
    let without_context = nullifier_from_proof(issue(), Scheme::VisaFdda);
    assert_eq!(nullifier_from_proof(issue(), Scheme::VisaFdda), without_context);

    let poll_a = nullifier_from_proof(issue_in_context("poll-a"), Scheme::VisaFdda);
    let poll_b = nullifier_from_proof(issue_in_context("poll-b"), Scheme::VisaFdda);
    assert_eq!(nullifier_from_proof(issue_in_context("poll-a"), Scheme::VisaFdda), poll_a);
    assert_ne!(poll_a, poll_b);
    assert_ne!(poll_a, without_context);
}

#[test]
fn proof_for_another_origin_is_rejected() {
    for issued in [issue(), issue_in_context("poll-a")] {
        let proof = prove(&receive_at(&issued, "other.example"), Scheme::VisaFdda).unwrap();
        let error = verify(issued, Scheme::VisaFdda, &proof).unwrap_err();
        assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
    }
}

#[test]
fn forged_nullifier_is_rejected() {
    let issued = issue();
    let proof = prove(&receive(&issued), Scheme::VisaFdda).unwrap();
    let forged_proof = forged(&proof, |public_inputs| {
        *public_inputs.last_mut().unwrap() += FieldElement::from(1u8);
    });
    let error = verify(issued, Scheme::VisaFdda, &forged_proof).unwrap_err();
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
}

#[test]
fn certificates_are_valid_through_their_expiry_month() {
    let expiry_month = YearMonth::new(2049, 12).unwrap();
    let month_after_expiry = YearMonth::new(2050, 1).unwrap();
    for scheme in Scheme::ALL {
        prove_and_verify(issue_in_month(expiry_month), scheme);

        let error = prove(&receive(&issue_in_month(month_after_expiry)), scheme).unwrap_err();
        assert!(matches!(error, Error::Proving(_)), "{error}");
    }
}

#[test]
fn proof_for_another_challenge_is_rejected() {
    for scheme in Scheme::ALL {
        let error = verify(issue(), scheme, &StaleProof::of(scheme).proof).unwrap_err();
        assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
    }
}

#[test]
fn altered_challenge_is_rejected() {
    let altered_month = YearMonth::new(2026, 8).unwrap();
    let altered_year = YearMonth::new(2027, 9).unwrap();
    for (scheme, altered_offset, prover_month) in [
        (Scheme::VisaFdda, FIRST_NONCE_BYTE_OFFSET, today()),
        (Scheme::VisaFdda, MONTH_OFFSET, altered_month),
        (Scheme::MastercardDda, LAST_NONCE_BYTE_OFFSET, today()),
        (Scheme::MastercardDda, YEAR_OFFSET, altered_year),
    ] {
        let issued = issue();
        let mut bytes = issued.to_bytes();
        bytes[altered_offset] ^= 1;
        let altered = Challenge::from_bytes(&bytes, ORIGIN, prover_month).unwrap();
        let proof = prove(&altered, scheme).unwrap();
        let error = verify(issued, scheme, &proof).unwrap_err();
        assert!(matches!(error, Error::PublicInputsMismatch), "{scheme:?} byte {altered_offset}: {error}");
    }
}

#[test]
fn other_ca_key_is_rejected() {
    let issued = issue();
    let proof = prove(&receive(&issued), Scheme::VisaFdda).unwrap();
    let other_ca_key = published_ca_key(Scheme::VisaFdda, OTHER_VISA_CA_KEY_INDEX);
    let error = CircuitKeys::of(Scheme::VisaFdda)
        .verifying_key
        .verify(issued, &other_ca_key, &proof)
        .unwrap_err();
    assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
}

#[test]
fn expired_ca_key_is_refused() {
    let ca_key = published_ca_key(Scheme::MastercardDda, EXPIRING_MASTERCARD_CA_KEY_INDEX);
    let month_after_expiry = YearMonth::new(2029, 1).unwrap();
    let keys = CircuitKeys::of(Scheme::MastercardDda);

    let error = keys
        .verifying_key
        .verify(issue_in_month(month_after_expiry), &ca_key, &StaleProof::of(Scheme::MastercardDda).proof)
        .unwrap_err();
    assert!(matches!(error, Error::ExpiredCaKey), "{error}");

    let challenge = receive(&issue_in_month(month_after_expiry));
    let card = test_card(&challenge, Scheme::MastercardDda);
    let error = keys.proving_key.prove(&challenge, &ca_key, &card, None).unwrap_err();
    assert!(matches!(error, Error::ExpiredCaKey), "{error}");
}

#[test]
fn proof_under_an_unknown_ca_modulus_is_rejected() {
    for scheme in Scheme::ALL {
        let error = published_ca_table().lookup_by_proof(&StaleProof::of(scheme).proof).unwrap_err();
        assert!(matches!(error, Error::UntrustedCaKey), "{error}");
    }
}

#[test]
fn proof_under_an_expired_ca_key_is_rejected() {
    let issued = issue();
    let proof = prove(&receive(&issued), Scheme::VisaFdda).unwrap();
    let mut expired_key = mock::test_ca_key_json(Scheme::VisaFdda);
    expired_key["expires"] = json!("2026-08-31");

    let ca_key = mock::ca_table_of(&[expired_key]).lookup_by_proof(&proof).unwrap();
    let error = CircuitKeys::of(Scheme::VisaFdda).verifying_key.verify(issued, &ca_key, &proof).unwrap_err();
    assert!(matches!(error, Error::ExpiredCaKey), "{error}");
}

#[test]
fn proof_under_an_ambiguous_ca_modulus_is_rejected() {
    for scheme in Scheme::ALL {
        let error = mock::test_ca_table().lookup_by_proof(&StaleProof::of(scheme).proof).unwrap_err();
        assert!(matches!(error, Error::AmbiguousCaKey), "{error}");
    }
}

#[test]
fn ca_modulus_shared_with_an_unsupported_rid_is_not_ambiguous() {
    let visa_key = mock::test_ca_key_json(Scheme::VisaFdda);
    let checksum = Sha1::new()
        .chain_update(UNSUPPORTED_RID)
        .chain_update(mock::decode_hex(&visa_key["index"]))
        .chain_update(mock::decode_hex(&visa_key["modulus"]))
        .chain_update(mock::decode_hex(&visa_key["exponent"]))
        .finalize();
    let mut unsupported_key = visa_key.clone();
    unsupported_key["rid"] = json!(const_hex::encode_upper(UNSUPPORTED_RID));
    unsupported_key["checksum"] = json!(const_hex::encode_upper(checksum));

    let ca_key = mock::ca_table_of(&[unsupported_key, visa_key])
        .lookup_by_proof(&StaleProof::of(Scheme::VisaFdda).proof)
        .unwrap();
    assert_eq!(ca_key.scheme(), Scheme::VisaFdda);
}

#[test]
fn proof_is_rejected_by_other_schemes_key() {
    let issued = issue();
    let visa_proof = prove(&receive(&issued), Scheme::VisaFdda).unwrap();
    let error = verify(issued, Scheme::MastercardDda, &visa_proof).unwrap_err();
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
}

#[test]
fn forged_nonce_is_rejected() {
    let issued = issue();
    let stale_proof = &StaleProof::of(Scheme::MastercardDda).proof;
    let forged_proof = forged(stale_proof, |public_inputs| {
        for (input, nonce_byte) in public_inputs[NONCE_INPUT_OFFSET..].iter_mut().zip(issued.nonce()) {
            *input = FieldElement::from(nonce_byte);
        }
    });
    let error = verify(issued, Scheme::MastercardDda, &forged_proof).unwrap_err();
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
}

#[test]
fn ca_key_of_other_scheme_is_refused() {
    let StaleProof { challenge, proof } = StaleProof::of(Scheme::MastercardDda);
    let visa_keys = CircuitKeys::of(Scheme::VisaFdda);
    let mastercard_keys = CircuitKeys::of(Scheme::MastercardDda);
    let mastercard_ca_key = test_ca_key(Scheme::MastercardDda);
    let visa_ca_key = published_ca_key(Scheme::VisaFdda, OTHER_VISA_CA_KEY_INDEX);
    let mastercard_card = test_card(challenge, Scheme::MastercardDda);

    for error in [
        visa_keys.proving_key.prove(challenge, &mastercard_ca_key, &mastercard_card, None).unwrap_err(),
        visa_keys.verifying_key.verify(issue(), &mastercard_ca_key, proof).unwrap_err(),
        mastercard_keys.verifying_key.verify(issue(), &visa_ca_key, proof).unwrap_err(),
    ] {
        assert!(matches!(error, Error::SchemeMismatch { .. }), "{error}");
    }
}

#[test]
fn card_of_other_scheme_is_refused() {
    let challenge = receive(&issue());
    let mastercard_card = test_card(&challenge, Scheme::MastercardDda);
    let error = CircuitKeys::of(Scheme::VisaFdda)
        .proving_key
        .prove(&challenge, &test_ca_key(Scheme::VisaFdda), &mastercard_card, None)
        .unwrap_err();
    assert!(matches!(error, Error::SchemeMismatch { .. }), "{error}");
}

#[test]
fn tampered_card_cannot_be_proved() {
    let challenge = receive(&issue());
    let mut tap = MockTap::of_scheme(&challenge, Scheme::VisaFdda);
    let signature = tap.value_by_tag.get_mut(DataObject::SignedDynamicApplicationData.tag()).unwrap();
    let middle = signature.len() / 2;
    signature[middle] ^= 1;
    let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
    assert!(matches!(error, Error::Proving(_)), "{error}");
}

#[test]
fn malformed_bytes_are_errors() {
    let proof = StaleProof::of(Scheme::VisaFdda).proof.to_bytes().unwrap();
    for bytes in [&[][..], &[0; 64], &proof[..100]] {
        assert!(matches!(ProvingKey::from_bytes(bytes), Err(Error::Serialization(_))));
        assert!(matches!(VerifyingKey::from_bytes(bytes), Err(Error::Serialization(_))));
        assert!(matches!(Proof::from_bytes(bytes), Err(Error::Serialization(_))));
    }
}

#[test]
fn decompression_bomb_is_rejected() {
    const PROVEKIT_HEADER_BYTE_LEN: usize = 20;
    const MEBIBYTE: usize = 1 << 20;
    const DECOMPRESSED_PROOF_MAX_BYTE_LEN: usize = 2 * MEBIBYTE;
    const LARGEST_BOMB_BYTE_LEN: usize = 64 * MEBIBYTE;
    const COMPRESSED_BOMB_MAX_BYTE_LEN: usize = 10_000;

    let proof = StaleProof::of(Scheme::VisaFdda).proof.to_bytes().unwrap();
    let header = &proof[..PROVEKIT_HEADER_BYTE_LEN];
    let decode = |compressed: Vec<u8>| Proof::from_bytes(&[header, &compressed].concat());
    let zeros = vec![0; LARGEST_BOMB_BYTE_LEN];
    let frame = |byte_len: usize| zstd::encode_all(&zeros[..byte_len], 0).unwrap();

    assert!(decode(frame(MEBIBYTE)).is_ok());
    for byte_len in [DECOMPRESSED_PROOF_MAX_BYTE_LEN + 1, LARGEST_BOMB_BYTE_LEN] {
        let without_stated_length = frame(byte_len);
        let with_stated_length = zstd::bulk::compress(&zeros[..byte_len], 0).unwrap();
        let two_frames = [frame(MEBIBYTE), frame(byte_len - MEBIBYTE)].concat();
        for bomb in [without_stated_length, with_stated_length, two_frames] {
            assert!(bomb.len() < COMPRESSED_BOMB_MAX_BYTE_LEN);
            assert!(matches!(decode(bomb), Err(Error::Serialization(_))));
        }
    }
}

#[test]
fn static_data_over_the_bound_is_an_error() {
    for scheme in Scheme::ALL {
        let challenge = receive(&issue());
        let mut tap = MockTap::of_scheme(&challenge, scheme);
        tap.signed_record_template_values = vec![vec![0; STATIC_DATA_MAX_BYTE_LEN + 1]];
        let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
        assert!(
            matches!(error, Error::InvalidCardData("variable-length data exceeds the circuit's bound")),
            "{error}"
        );
    }
}

#[test]
fn data_objects_of_the_wrong_length_do_not_make_a_card() {
    let objects_of_any_scheme = [
        DataObject::IssuerPublicKeyCertificate,
        DataObject::IssuerPublicKeyExponent,
        DataObject::IccPublicKeyCertificate,
        DataObject::IccPublicKeyExponent,
        DataObject::SignedDynamicApplicationData,
    ];
    let objects_of_mastercard = [DataObject::ApplicationInterchangeProfile, DataObject::IssuerPublicKeyRemainder];
    let challenge = receive(&issue());
    for (scheme, objects) in [
        (Scheme::VisaFdda, objects_of_any_scheme.to_vec()),
        (Scheme::MastercardDda, [&objects_of_any_scheme[..], &objects_of_mastercard].concat()),
    ] {
        for object in objects {
            let mut tap = MockTap::of_scheme(&challenge, scheme);
            tap.value_by_tag.get_mut(object.tag()).unwrap().push(0);
            let error = tap.card().err().unwrap();
            assert!(matches!(error, Error::WrongLength { .. }), "{scheme:?} {object}: {error}");

            tap.value_by_tag.remove(object.tag());
            let error = tap.card().err().unwrap();
            assert!(
                matches!(error, Error::MissingDataObject(missing) if missing.tag() == object.tag()),
                "{scheme:?} {object}: {error}"
            );
        }
    }
}

#[test]
fn visa_cards_prove_with_card_auth_related_data_of_5_to_16_bytes() {
    for byte_len in [5, 6, 8, 16] {
        let issued = issue();
        let received = receive(&issued);
        let tap = MockTap::altered_before_signing(&received, circuit_name(Scheme::VisaFdda), |value_by_tag| {
            let card_auth_related_data = value_by_tag.get_mut(DataObject::CardAuthenticationRelatedData.tag()).unwrap();
            card_auth_related_data.resize(byte_len, 0xA5);
        });
        let proof = prove_tap_without_bin_table(&received, &tap).unwrap();
        verify(issued, Scheme::VisaFdda, &proof).unwrap();
    }
}

#[test]
fn invalid_card_auth_related_data_does_not_make_a_card() {
    const FDDA_VERSION: u8 = 1;
    const WRONG_LENGTH: &str = "card authentication related data (9F69) must be 5 to 16 bytes";
    const WRONG_VERSION: &str = "the fDDA version in 9F69 must be 1";

    let mut tap = MockTap::of_scheme(&receive(&issue()), Scheme::VisaFdda);
    for (expected_reason, invalid) in [
        (WRONG_LENGTH, Vec::new()),
        (WRONG_LENGTH, vec![FDDA_VERSION; 4]),
        (WRONG_LENGTH, vec![FDDA_VERSION; 17]),
        (WRONG_VERSION, vec![FDDA_VERSION + 1; 7]),
    ] {
        tap.value_by_tag.insert(DataObject::CardAuthenticationRelatedData.tag().to_vec(), invalid);
        let error = tap.card().err().unwrap();
        assert!(matches!(error, Error::InvalidCardData(reason) if reason == expected_reason), "{error}");
    }

    tap.value_by_tag.remove(DataObject::CardAuthenticationRelatedData.tag());
    let error = tap.card().err().unwrap();
    assert!(matches!(error, Error::MissingDataObject(DataObject::CardAuthenticationRelatedData)), "{error}");
}

#[test]
fn unsupported_exponents_and_tag_lists_do_not_make_a_card() {
    const UNSUPPORTED_EXPONENT: &str = "a public key exponent is not 3";
    const UNSUPPORTED_TAG_LIST: &str = "the static data authentication tag list names a tag other than 82";

    let challenge = receive(&issue());
    for (expected_reason, object, unsupported_value) in [
        (UNSUPPORTED_EXPONENT, DataObject::IssuerPublicKeyExponent, 5),
        (UNSUPPORTED_EXPONENT, DataObject::IccPublicKeyExponent, 5),
        (UNSUPPORTED_TAG_LIST, DataObject::StaticDataAuthenticationTagList, 0x57),
    ] {
        let mut tap = MockTap::of_scheme(&challenge, Scheme::MastercardDda);
        tap.value_by_tag.insert(object.tag().to_vec(), vec![unsupported_value]);
        let error = tap.card().err().unwrap();
        assert!(
            matches!(error, Error::InvalidCardData(reason) if reason == expected_reason),
            "{object}: {error}"
        );
    }
}

#[test]
fn bin_attributes_are_disclosed() {
    for (scheme, expected_attributes, expected_brand_name) in [
        (
            Scheme::VisaFdda,
            DisclosedAttributes {
                numeric_country_code: CountryCode::from_u16(999),
                card_type: Some(CardType::Credit),
                brand_code: BrandCode::from_u8(2),
                commercial: Some(false),
            },
            "VISA",
        ),
        (
            Scheme::MastercardDda,
            DisclosedAttributes {
                numeric_country_code: CountryCode::from_u16(998),
                card_type: Some(CardType::Prepaid),
                brand_code: BrandCode::from_u8(1),
                commercial: Some(true),
            },
            "MASTERCARD",
        ),
    ] {
        let disclosed = prove_and_verify(issue_requesting(RequestedAttributes::ALL), scheme).disclosed_attributes;
        assert_eq!(disclosed, expected_attributes);
        assert_eq!(bin_table().brand_name(disclosed.brand_code.unwrap()), Some(expected_brand_name));
    }
}

#[test]
fn only_requested_attributes_are_disclosed() {
    for (issued, expected_attributes) in [
        (
            issue_requesting(RequestedAttributes::CARD_TYPE | RequestedAttributes::COMMERCIAL),
            DisclosedAttributes {
                card_type: Some(CardType::Credit),
                commercial: Some(false),
                ..DisclosedAttributes::default()
            },
        ),
        (issue(), DisclosedAttributes::default()),
    ] {
        assert_eq!(prove_and_verify(issued, Scheme::VisaFdda).disclosed_attributes, expected_attributes);
    }
}

#[test]
fn disclosure_needs_the_challenges_bin_table() {
    let prove_with_bin_table = |issued: &Challenge<Issued>, table: Option<&BinTable>| {
        let received = receive(issued);
        let card = test_card(&received, Scheme::VisaFdda);
        CircuitKeys::of(Scheme::VisaFdda)
            .proving_key
            .prove(&received, &test_ca_key(Scheme::VisaFdda), &card, table)
    };
    let other_table = bin_table_without_the_visa_range();

    let issued = issue_requesting(RequestedAttributes::ALL);
    for wrong_table in [None, Some(&other_table)] {
        let error = prove_with_bin_table(&issued, wrong_table).unwrap_err();
        assert!(matches!(error, Error::WrongBinTable), "{error}");
    }

    let issued = issue().request_attributes(other_table.root(), RequestedAttributes::COUNTRY);
    let error = prove_with_bin_table(&issued, Some(&other_table)).unwrap_err();
    assert!(matches!(error, Error::PanNotInBinTable), "{error}");
}

#[test]
fn altered_disclosure_is_rejected() {
    const COUNTRY_ATTRIBUTE_BIT: u8 = 1;

    let issued = issue_requesting(RequestedAttributes::ALL);
    let mut bytes = issued.to_bytes();
    let attributes_offset = bytes.len() - BIN_ROOT_BYTE_LEN - ATTRIBUTES_BYTE_LEN;
    bytes[attributes_offset] = COUNTRY_ATTRIBUTE_BIT;
    let altered = Challenge::from_bytes(&bytes, ORIGIN, today()).unwrap();
    assert_eq!(altered.requested_attributes(), Some(RequestedAttributes::COUNTRY));

    let proof = prove(&altered, Scheme::VisaFdda).unwrap();
    let error = verify(issued, Scheme::VisaFdda, &proof).unwrap_err();
    assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
}

#[test]
fn forged_country_is_rejected() {
    let verify_forged_country = |issued: Challenge<Issued>, forged_country_code: u16| {
        let proof = prove(&receive(&issued), Scheme::VisaFdda).unwrap();
        let forged_proof = forged(&proof, |public_inputs| {
            let country_offset = public_inputs.len() - CIRCUIT_OUTPUT_COUNT;
            public_inputs[country_offset] = FieldElement::from(forged_country_code);
        });
        verify(issued, Scheme::VisaFdda, &forged_proof).unwrap_err()
    };

    let error = verify_forged_country(issue_requesting(RequestedAttributes::ALL), 840);
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
    let error = verify_forged_country(issue_requesting(RequestedAttributes::ALL), 1000);
    assert!(matches!(error, Error::PublicInputsMismatch), "out of range: {error}");
    let error = verify_forged_country(issue(), 5);
    assert!(matches!(error, Error::PublicInputsMismatch), "not requested: {error}");
}
