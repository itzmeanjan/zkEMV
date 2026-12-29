use std::{collections::HashSet, sync::OnceLock};

use emv::{
    BinTable, BrandCode, CaKey, CaTable, Card, CardType, Challenge, CompiledCircuit, Context, CountryCode, DataObject, DisclosedAttributes, Error, Issued,
    Nullifier, Origin, Proof, ProvingKey, ProvingKeys, Received, RequestedAttributes, Result, Verified, VerifyingKey, VerifyingKeys, YearMonth,
};
use provekit_common::{FieldElement, NoirProof, file};
use serde_json::json;

mod common;
use common::{
    mock::{self, GenerateAc, MockTap, TestCircuit},
    session::{ORIGIN, issue, issue_in_month, receive, receive_at, today},
};

const VISA_WITH_STATIC_DATA_FIXTURE: &str = "visa_fdda_oda";
const TEST_CA_KEY_INDEX: u8 = 0xEE;
const OTHER_VISA_CA_KEY_INDEX: u8 = 0x09;
const EXPIRING_MASTERCARD_CA_KEY_INDEX: u8 = 0x06;

const CIRCUIT_ID_BYTE_LEN: usize = 32;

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

struct PerCircuit<Value> {
    visa_fdda: OnceLock<Value>,
    mastercard_dda: OnceLock<Value>,
    mastercard_cda: OnceLock<Value>,
}

impl<Value> PerCircuit<Value> {
    const fn new() -> Self {
        Self {
            visa_fdda: OnceLock::new(),
            mastercard_dda: OnceLock::new(),
            mastercard_cda: OnceLock::new(),
        }
    }

    fn get_or_init(&self, circuit: TestCircuit, init: impl FnOnce() -> Value) -> &Value {
        match circuit {
            TestCircuit::VisaFdda => &self.visa_fdda,
            TestCircuit::MastercardDda => &self.mastercard_dda,
            TestCircuit::MastercardCda => &self.mastercard_cda,
        }
        .get_or_init(init)
    }
}

struct CircuitKeys {
    proving_key: ProvingKey,
    verifying_key: VerifyingKey,
}

impl CircuitKeys {
    fn of(circuit: TestCircuit) -> &'static Self {
        static KEYS: PerCircuit<CircuitKeys> = PerCircuit::new();
        KEYS.get_or_init(circuit, || {
            let (proving_key, verifying_key) = CompiledCircuit::from_nargo_json(&mock::compiled_circuit_json(circuit))
                .unwrap()
                .prepare()
                .unwrap();

            let deserialized = Self {
                proving_key: ProvingKey::from_bytes(&proving_key.to_bytes().unwrap()).unwrap(),
                verifying_key: VerifyingKey::from_bytes(&verifying_key.to_bytes().unwrap()).unwrap(),
            };
            assert_eq!(deserialized.proving_key.circuit_id(), proving_key.circuit_id());
            assert_eq!(deserialized.verifying_key.circuit_id(), proving_key.circuit_id());
            assert_eq!(deserialized.proving_key.circuit_parameters(), proving_key.circuit_parameters());
            assert_eq!(deserialized.verifying_key.circuit_parameters(), verifying_key.circuit_parameters());
            deserialized
        })
    }
}

fn proving_key_copy(circuit: TestCircuit) -> ProvingKey {
    ProvingKey::from_bytes(&CircuitKeys::of(circuit).proving_key.to_bytes().unwrap()).unwrap()
}

fn verifying_key_copy(circuit: TestCircuit) -> VerifyingKey {
    VerifyingKey::from_bytes(&CircuitKeys::of(circuit).verifying_key.to_bytes().unwrap()).unwrap()
}

fn stale_proof(circuit: TestCircuit) -> &'static Proof {
    static PROOFS: PerCircuit<Proof> = PerCircuit::new();
    PROOFS.get_or_init(circuit, || prove(&receive(&issue()), circuit).unwrap())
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

fn published_ca_key(circuit: TestCircuit, index: u8) -> CaKey {
    published_ca_table().lookup(circuit.rid(), index).unwrap()
}

fn test_ca_key(circuit: TestCircuit) -> CaKey {
    mock::test_ca_table().lookup(circuit.rid(), TEST_CA_KEY_INDEX).unwrap()
}

fn test_card(challenge: &Challenge<Received>, circuit: TestCircuit) -> Card {
    MockTap::of_circuit(challenge, circuit).card().unwrap()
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

fn prove(challenge: &Challenge<Received>, circuit: TestCircuit) -> Result<Proof> {
    let card = test_card(challenge, circuit);
    let proof = CircuitKeys::of(circuit)
        .proving_key
        .prove(challenge, &test_ca_key(circuit), &card, Some(bin_table()))?;
    Proof::from_bytes(&proof.to_bytes()?)
}

fn prove_tap_without_bin_table(challenge: &Challenge<Received>, tap: &MockTap) -> Result<Proof> {
    CircuitKeys::of(tap.circuit)
        .proving_key
        .prove(challenge, &tap.ca_key, &tap.card().unwrap(), None)
}

fn verify(issued: Challenge<Issued>, circuit: TestCircuit, proof: &Proof) -> Result<Verified> {
    let ca_key = mock::test_ca_table().lookup_by_proof(proof)?;
    CircuitKeys::of(circuit).verifying_key.verify(issued, &ca_key, proof)
}

fn prove_and_verify(issued: Challenge<Issued>, circuit: TestCircuit) -> Verified {
    let proof = prove(&receive(&issued), circuit).unwrap();
    verify(issued, circuit, &proof).unwrap()
}

fn nullifier_from_proof(issued: Challenge<Issued>, circuit: TestCircuit) -> Nullifier {
    prove_and_verify(issued, circuit).nullifier
}

fn forged(proof: &Proof, alter_public_inputs: impl FnOnce(&mut [FieldElement])) -> Proof {
    let bytes = proof.to_bytes().unwrap();
    let (circuit_id, noir_proof) = bytes.split_at(CIRCUIT_ID_BYTE_LEN);
    let mut forged: NoirProof = file::deserialize(noir_proof).unwrap();
    alter_public_inputs(&mut forged.public_inputs.0);
    Proof::from_bytes(&[circuit_id, &file::serialize(&forged).unwrap()].concat()).unwrap()
}

fn with_circuit_id(proof: &Proof, circuit_id: [u8; CIRCUIT_ID_BYTE_LEN]) -> Proof {
    let mut bytes = proof.to_bytes().unwrap();
    bytes[..CIRCUIT_ID_BYTE_LEN].copy_from_slice(&circuit_id);
    Proof::from_bytes(&bytes).unwrap()
}

#[test]
fn fresh_challenge_proves_and_verifies() {
    for circuit in TestCircuit::ALL {
        prove_and_verify(issue(), circuit);
    }
}

#[test]
fn visa_card_with_static_data_proves_and_verifies() {
    let issued = issue_requesting(RequestedAttributes::ALL);
    let expected_nullifier = issued.nullifier_of(&fixture_icc_modulus(VISA_WITH_STATIC_DATA_FIXTURE)).unwrap();
    let received = receive(&issued);
    let tap = MockTap::of_fixture(&received, VISA_WITH_STATIC_DATA_FIXTURE);
    assert!(!tap.signed_record_template_values.concat().is_empty());

    let proof = CircuitKeys::of(TestCircuit::VisaFdda)
        .proving_key
        .prove(&received, &tap.ca_key, &tap.card().unwrap(), Some(bin_table()))
        .unwrap();
    let verified = verify(issued, TestCircuit::VisaFdda, &proof).unwrap();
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
    for circuit in TestCircuit::ALL {
        for issued in [issue(), issue_in_context("poll-a")] {
            let expected = issued.nullifier_of(&fixture_icc_modulus(circuit.name())).unwrap();
            assert_eq!(nullifier_from_proof(issued, circuit), expected);
        }
    }
}

#[test]
fn nullifier_repeats_only_within_a_context() {
    let without_context = nullifier_from_proof(issue(), TestCircuit::VisaFdda);
    assert_eq!(nullifier_from_proof(issue(), TestCircuit::VisaFdda), without_context);

    let poll_a = nullifier_from_proof(issue_in_context("poll-a"), TestCircuit::VisaFdda);
    let poll_b = nullifier_from_proof(issue_in_context("poll-b"), TestCircuit::VisaFdda);
    assert_eq!(nullifier_from_proof(issue_in_context("poll-a"), TestCircuit::VisaFdda), poll_a);
    assert_ne!(poll_a, poll_b);
    assert_ne!(poll_a, without_context);
}

#[test]
fn proof_for_another_origin_is_rejected() {
    for issued in [issue(), issue_in_context("poll-a")] {
        let proof = prove(&receive_at(&issued, "other.example"), TestCircuit::VisaFdda).unwrap();
        let error = verify(issued, TestCircuit::VisaFdda, &proof).unwrap_err();
        assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
    }
}

#[test]
fn forged_nullifier_is_rejected() {
    let issued = issue();
    let proof = prove(&receive(&issued), TestCircuit::VisaFdda).unwrap();
    let forged_proof = forged(&proof, |public_inputs| {
        *public_inputs.last_mut().unwrap() += FieldElement::from(1u8);
    });
    let error = verify(issued, TestCircuit::VisaFdda, &forged_proof).unwrap_err();
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
}

#[test]
fn certificates_are_valid_through_their_expiry_month() {
    let expiry_month = YearMonth::new(2049, 12).unwrap();
    let month_after_expiry = YearMonth::new(2050, 1).unwrap();
    for circuit in TestCircuit::ALL {
        prove_and_verify(issue_in_month(expiry_month), circuit);

        let error = prove(&receive(&issue_in_month(month_after_expiry)), circuit).unwrap_err();
        assert!(matches!(error, Error::Proving(_)), "{error}");
    }
}

#[test]
fn proof_for_another_challenge_is_rejected() {
    for circuit in TestCircuit::ALL {
        let error = verify(issue(), circuit, stale_proof(circuit)).unwrap_err();
        assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
    }
}

#[test]
fn altered_challenge_is_rejected() {
    let altered_month = YearMonth::new(2026, 8).unwrap();
    let altered_year = YearMonth::new(2027, 9).unwrap();
    for (circuit, altered_offset, prover_month) in [
        (TestCircuit::VisaFdda, FIRST_NONCE_BYTE_OFFSET, today()),
        (TestCircuit::VisaFdda, MONTH_OFFSET, altered_month),
        (TestCircuit::MastercardDda, LAST_NONCE_BYTE_OFFSET, today()),
        (TestCircuit::MastercardDda, YEAR_OFFSET, altered_year),
    ] {
        let issued = issue();
        let mut bytes = issued.to_bytes();
        bytes[altered_offset] ^= 1;
        let altered = Challenge::from_bytes(&bytes, Origin::try_from(ORIGIN).unwrap(), prover_month).unwrap();
        let proof = prove(&altered, circuit).unwrap();
        let error = verify(issued, circuit, &proof).unwrap_err();
        assert!(matches!(error, Error::PublicInputsMismatch), "{circuit:?} byte {altered_offset}: {error}");
    }
}

#[test]
fn other_ca_key_is_rejected() {
    let issued = issue();
    let proof = prove(&receive(&issued), TestCircuit::VisaFdda).unwrap();
    let other_ca_key = published_ca_key(TestCircuit::VisaFdda, OTHER_VISA_CA_KEY_INDEX);
    let error = CircuitKeys::of(TestCircuit::VisaFdda)
        .verifying_key
        .verify(issued, &other_ca_key, &proof)
        .unwrap_err();
    assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
}

#[test]
fn expired_ca_key_is_refused() {
    let ca_key = published_ca_key(TestCircuit::MastercardDda, EXPIRING_MASTERCARD_CA_KEY_INDEX);
    let month_after_expiry = YearMonth::new(2029, 1).unwrap();
    let keys = CircuitKeys::of(TestCircuit::MastercardDda);

    let error = keys
        .verifying_key
        .verify(issue_in_month(month_after_expiry), &ca_key, stale_proof(TestCircuit::MastercardDda))
        .unwrap_err();
    assert!(matches!(error, Error::ExpiredCaKey), "{error}");

    let challenge = receive(&issue_in_month(month_after_expiry));
    let card = test_card(&challenge, TestCircuit::MastercardDda);
    let error = keys.proving_key.prove(&challenge, &ca_key, &card, None).unwrap_err();
    assert!(matches!(error, Error::ExpiredCaKey), "{error}");
}

#[test]
fn proof_under_an_unknown_ca_modulus_is_rejected() {
    for circuit in TestCircuit::ALL {
        let error = published_ca_table().lookup_by_proof(stale_proof(circuit)).unwrap_err();
        assert!(matches!(error, Error::UntrustedCaKey), "{error}");
    }
}

#[test]
fn proof_under_a_ca_modulus_expired_for_any_rid_is_rejected() {
    let issued = issue();
    let proof = prove(&receive(&issued), TestCircuit::VisaFdda).unwrap();
    let mut table = mock::test_ca_keys_json();
    table["keys"][0]["expires"] = json!("2026-08-31");
    assert_eq!(table["keys"][0]["modulus"], table["keys"][1]["modulus"]);
    assert!(table["keys"][1]["expires"].is_null());

    let ca_key = CaTable::from_json(table.to_string().as_bytes()).unwrap().lookup_by_proof(&proof).unwrap();
    let error = CircuitKeys::of(TestCircuit::VisaFdda)
        .verifying_key
        .verify(issued, &ca_key, &proof)
        .unwrap_err();
    assert!(matches!(error, Error::ExpiredCaKey), "{error}");
}

#[test]
fn circuit_id_is_the_same_for_each_preparation_and_different_for_each_circuit() {
    let circuit_ids = TestCircuit::ALL.map(|circuit| {
        let (proving_key, verifying_key) = CompiledCircuit::from_nargo_json(&mock::compiled_circuit_json(circuit))
            .unwrap()
            .prepare()
            .unwrap();
        assert_eq!(proving_key.circuit_id(), CircuitKeys::of(circuit).proving_key.circuit_id());
        assert_eq!(verifying_key.circuit_id(), proving_key.circuit_id());
        assert_eq!(stale_proof(circuit).circuit_id(), proving_key.circuit_id());
        proving_key.circuit_id()
    });
    let distinct_circuit_ids: HashSet<_> = circuit_ids.into_iter().collect();
    assert_eq!(distinct_circuit_ids.len(), TestCircuit::ALL.len());
}

#[test]
fn proof_of_another_circuit_is_rejected() {
    let issued = issue();
    let visa_proof = prove(&receive(&issued), TestCircuit::VisaFdda).unwrap();
    let error = verify(issued, TestCircuit::MastercardDda, &visa_proof).unwrap_err();
    assert!(
        matches!(error, Error::UnacceptedCircuit(circuit_id) if circuit_id == visa_proof.circuit_id()),
        "{error}"
    );
}

#[test]
fn key_sets_select_the_circuit_of_the_card_and_of_the_proof() {
    let proving_keys = ProvingKeys::new(TestCircuit::ALL.map(proving_key_copy)).unwrap();
    let verifying_keys = VerifyingKeys::new(TestCircuit::ALL.map(verifying_key_copy)).unwrap();
    for circuit in TestCircuit::ALL {
        let issued = issue();
        let received = receive(&issued);
        let ca_key = test_ca_key(circuit);
        let proof = proving_keys.prove(&received, &ca_key, &test_card(&received, circuit), None).unwrap();
        assert_eq!(proof.circuit_id(), CircuitKeys::of(circuit).verifying_key.circuit_id());
        verifying_keys.verify(issued, &ca_key, &proof).unwrap();
    }
}

#[test]
fn proving_keys_refuse_a_card_that_no_key_supports() {
    let proving_keys = ProvingKeys::new([proving_key_copy(TestCircuit::VisaFdda)]).unwrap();
    let challenge = receive(&issue());
    let mastercard_card = test_card(&challenge, TestCircuit::MastercardDda);
    let error = proving_keys
        .prove(&challenge, &test_ca_key(TestCircuit::MastercardDda), &mastercard_card, None)
        .unwrap_err();
    assert!(
        matches!(error, Error::UnsupportedCard(needed) if needed == mastercard_card.circuit_parameters()),
        "{error}"
    );
}

#[test]
fn verifying_keys_reject_an_unknown_circuit_id() {
    let verifying_keys = VerifyingKeys::new([verifying_key_copy(TestCircuit::VisaFdda)]).unwrap();
    let ca_key = test_ca_key(TestCircuit::VisaFdda);
    let issued = issue();
    let unknown_id_proof = with_circuit_id(&prove(&receive(&issued), TestCircuit::VisaFdda).unwrap(), [0xFF; CIRCUIT_ID_BYTE_LEN]);
    for (challenge, proof) in [(issued, &unknown_id_proof), (issue(), stale_proof(TestCircuit::MastercardDda))] {
        let error = verifying_keys.verify(challenge, &ca_key, proof).unwrap_err();
        assert!(
            matches!(error, Error::UnacceptedCircuit(circuit_id) if circuit_id == proof.circuit_id()),
            "{error}"
        );
    }
}

#[test]
fn verifying_keys_reject_a_proof_with_the_id_of_another_accepted_circuit() {
    let verifying_keys = VerifyingKeys::new(TestCircuit::ALL.map(verifying_key_copy)).unwrap();
    let mastercard_circuit_id = CircuitKeys::of(TestCircuit::MastercardDda).verifying_key.circuit_id();
    let issued = issue();
    let visa_proof = prove(&receive(&issued), TestCircuit::VisaFdda).unwrap();
    let relabelled_proof = with_circuit_id(&visa_proof, mastercard_circuit_id.to_be_bytes());
    let error = verifying_keys
        .verify(issued, &test_ca_key(TestCircuit::VisaFdda), &relabelled_proof)
        .unwrap_err();
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
}

#[test]
fn key_sets_refuse_a_second_key_for_one_circuit() {
    let circuit = TestCircuit::VisaFdda;
    let CircuitKeys { proving_key, verifying_key } = CircuitKeys::of(circuit);

    let error = ProvingKeys::new([circuit, circuit].map(proving_key_copy)).err().unwrap();
    assert!(
        matches!(error, Error::DuplicateProvingKey(parameters) if parameters == proving_key.circuit_parameters()),
        "{error}"
    );
    let error = VerifyingKeys::new([circuit, circuit].map(verifying_key_copy)).err().unwrap();
    assert!(
        matches!(error, Error::DuplicateVerifyingKey(circuit_id) if circuit_id == verifying_key.circuit_id()),
        "{error}"
    );
}

#[test]
fn forged_nonce_is_rejected() {
    let issued = issue();
    let stale_proof = stale_proof(TestCircuit::MastercardDda);
    let forged_proof = forged(stale_proof, |public_inputs| {
        for (input, nonce_byte) in public_inputs[NONCE_INPUT_OFFSET..].iter_mut().zip(issued.nonce()) {
            *input = FieldElement::from(nonce_byte);
        }
    });
    let error = verify(issued, TestCircuit::MastercardDda, &forged_proof).unwrap_err();
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
}

#[test]
fn card_of_another_circuit_is_refused() {
    let challenge = receive(&issue());
    let mastercard_card = test_card(&challenge, TestCircuit::MastercardDda);
    let error = CircuitKeys::of(TestCircuit::VisaFdda)
        .proving_key
        .prove(&challenge, &test_ca_key(TestCircuit::VisaFdda), &mastercard_card, None)
        .unwrap_err();
    assert!(
        matches!(error, Error::UnsupportedCard(needed) if needed == mastercard_card.circuit_parameters()),
        "{error}"
    );
}

#[test]
fn cda_and_dda_cards_need_different_circuits() {
    let challenge = receive(&issue());
    for (circuit, card_circuit) in [
        (TestCircuit::MastercardDda, TestCircuit::MastercardCda),
        (TestCircuit::MastercardCda, TestCircuit::MastercardDda),
    ] {
        let card = test_card(&challenge, card_circuit);
        let error = CircuitKeys::of(circuit)
            .proving_key
            .prove(&challenge, &test_ca_key(circuit), &card, None)
            .unwrap_err();
        assert!(
            matches!(error, Error::UnsupportedCard(needed) if needed == card.circuit_parameters()),
            "{circuit:?}: {error}"
        );
    }
}

#[test]
fn tampered_card_cannot_be_proved() {
    let challenge = receive(&issue());
    let mut tap = MockTap::of_circuit(&challenge, TestCircuit::VisaFdda);
    let signature = tap.value_by_tag.get_mut(DataObject::SignedDynamicApplicationData.tag()).unwrap();
    let middle = signature.len() / 2;
    signature[middle] ^= 1;
    let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
    assert!(matches!(error, Error::Proving(_)), "{error}");
}

#[test]
fn malformed_bytes_are_errors() {
    let proof = stale_proof(TestCircuit::VisaFdda).to_bytes().unwrap();
    for bytes in [
        &[][..],
        &[0; 64],
        &proof[..CIRCUIT_ID_BYTE_LEN - 1],
        &proof[..CIRCUIT_ID_BYTE_LEN],
        &proof[..100],
    ] {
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

    let proof = stale_proof(TestCircuit::VisaFdda).to_bytes().unwrap();
    let header = &proof[..CIRCUIT_ID_BYTE_LEN + PROVEKIT_HEADER_BYTE_LEN];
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
    for circuit in TestCircuit::ALL {
        let challenge = receive(&issue());
        let mut tap = MockTap::of_circuit(&challenge, circuit);
        tap.signed_record_template_values = vec![vec![0; STATIC_DATA_MAX_BYTE_LEN + 1]];
        let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
        assert!(
            matches!(error, Error::InvalidCardData("variable-length data exceeds the circuit's bound")),
            "{error}"
        );
    }
}

#[test]
fn missing_data_objects_do_not_make_a_card() {
    let objects_of_any_card = [
        DataObject::IssuerPublicKeyCertificate,
        DataObject::IssuerPublicKeyExponent,
        DataObject::IccPublicKeyCertificate,
        DataObject::IccPublicKeyExponent,
        DataObject::SignedDynamicApplicationData,
    ];
    let objects_of_mastercard = [DataObject::ApplicationInterchangeProfile, DataObject::IssuerPublicKeyRemainder];
    let challenge = receive(&issue());
    for (circuit, objects) in [
        (TestCircuit::VisaFdda, objects_of_any_card.to_vec()),
        (TestCircuit::MastercardDda, [&objects_of_any_card[..], &objects_of_mastercard].concat()),
        (TestCircuit::MastercardCda, [&objects_of_any_card[..], &objects_of_mastercard].concat()),
    ] {
        for object in objects {
            let mut tap = MockTap::of_circuit(&challenge, circuit);
            tap.value_by_tag.remove(object.tag()).unwrap();
            let error = tap.card().err().unwrap();
            assert!(
                matches!(error, Error::MissingDataObject(missing) if missing.tag() == object.tag()),
                "{circuit:?} {object}: {error}"
            );
        }
    }
}

#[test]
fn data_objects_of_the_wrong_length_do_not_make_a_card() {
    let challenge = receive(&issue());
    for object in [
        DataObject::IssuerPublicKeyExponent,
        DataObject::IccPublicKeyExponent,
        DataObject::ApplicationInterchangeProfile,
        DataObject::IssuerPublicKeyRemainder,
    ] {
        let mut tap = MockTap::of_circuit(&challenge, TestCircuit::MastercardDda);
        tap.value_by_tag.get_mut(object.tag()).unwrap().push(0);
        let error = tap.card().err().unwrap();
        assert!(matches!(error, Error::WrongLength { .. }), "{object}: {error}");
    }
}

#[test]
fn card_with_other_key_lengths_is_refused() {
    let challenge = receive(&issue());
    for signature in [
        DataObject::IssuerPublicKeyCertificate,
        DataObject::IccPublicKeyCertificate,
        DataObject::SignedDynamicApplicationData,
    ] {
        let mut tap = MockTap::of_circuit(&challenge, TestCircuit::VisaFdda);
        tap.value_by_tag.get_mut(signature.tag()).unwrap().push(0);
        let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
        assert!(matches!(error, Error::UnsupportedCard(_)), "{signature}: {error}");
    }
}

#[test]
fn circuit_parameters_are_read_from_the_circuit_and_from_the_card() {
    let challenge = receive(&issue());
    for (circuit, issuer_pubkey_byte_len, icc_pubkey_byte_len) in [
        (TestCircuit::VisaFdda, 176, 128),
        (TestCircuit::MastercardDda, 240, 144),
        (TestCircuit::MastercardCda, 240, 144),
    ] {
        let parameters = CircuitKeys::of(circuit).proving_key.circuit_parameters();
        assert_eq!(parameters.oda_method(), circuit.oda_method());
        assert_eq!(parameters.ca_pubkey_byte_len(), 248);
        assert_eq!(parameters.issuer_pubkey_byte_len(), issuer_pubkey_byte_len);
        assert_eq!(parameters.icc_pubkey_byte_len(), icc_pubkey_byte_len);
        assert_eq!(CircuitKeys::of(circuit).verifying_key.circuit_parameters(), parameters);
        assert_eq!(test_card(&challenge, circuit).circuit_parameters(), parameters);
    }
}

#[test]
fn visa_cards_prove_with_card_auth_related_data_of_5_to_16_bytes() {
    for byte_len in [5, 6, 8, 16] {
        let issued = issue();
        let received = receive(&issued);
        let tap = MockTap::altered_before_signing(&received, TestCircuit::VisaFdda.name(), |responses| {
            let card_auth_related_data = responses.value_by_tag.get_mut(DataObject::CardAuthenticationRelatedData.tag()).unwrap();
            card_auth_related_data.resize(byte_len, 0xA5);
        });
        let proof = prove_tap_without_bin_table(&received, &tap).unwrap();
        verify(issued, TestCircuit::VisaFdda, &proof).unwrap();
    }
}

fn cda_tap_with_altered_generate_ac(challenge: &Challenge<Received>, alter: impl FnOnce(&mut GenerateAc)) -> MockTap {
    MockTap::altered_before_signing(challenge, TestCircuit::MastercardCda.name(), |responses| {
        alter(responses.generate_ac.as_mut().unwrap());
    })
}

#[test]
fn cda_cards_prove_with_issuer_application_data_of_0_to_32_bytes() {
    const RESPONSE_BEFORE_ISSUER_APPLICATION_DATA_BYTE_LEN: usize = 157;

    for issuer_application_data in [Vec::new(), [&[0x9F, 0x10, 0x20][..], &[0xA5; 32]].concat()] {
        let issued = issue();
        let received = receive(&issued);
        let tap = cda_tap_with_altered_generate_ac(&received, |generate_ac| {
            generate_ac.response_template_value.truncate(RESPONSE_BEFORE_ISSUER_APPLICATION_DATA_BYTE_LEN);
            generate_ac.response_template_value.extend(&issuer_application_data);
        });
        let proof = prove_tap_without_bin_table(&received, &tap).unwrap();
        verify(issued, TestCircuit::MastercardCda, &proof).unwrap();
    }
}

#[test]
fn cda_card_with_a_signed_nonzero_amount_or_currency_cannot_be_proved() {
    const LAST_AMOUNT_BYTE_OFFSET: usize = 5;
    const LAST_CURRENCY_BYTE_OFFSET: usize = 20;

    let challenge = receive(&issue());
    for nonzero_offset in [LAST_AMOUNT_BYTE_OFFSET, LAST_CURRENCY_BYTE_OFFSET] {
        let tap = cda_tap_with_altered_generate_ac(&challenge, |generate_ac| generate_ac.cdol1_data[nonzero_offset] = 1);
        let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
        assert!(matches!(error, Error::Proving(_)), "{nonzero_offset}: {error}");
    }
}

#[test]
fn cda_card_with_transaction_data_that_it_did_not_sign_cannot_be_proved() {
    let challenge = receive(&issue());
    let mut tap = MockTap::of_circuit(&challenge, TestCircuit::MastercardCda);
    *tap.generate_ac.as_mut().unwrap().cdol1_data.last_mut().unwrap() ^= 1;
    let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
    assert!(matches!(error, Error::Proving(_)), "{error}");
}

#[test]
fn cda_transaction_data_longer_than_the_circuits_bound_is_an_error() {
    const TRANSACTION_DATA_MAX_BYTE_LEN: usize = 119;

    let challenge = receive(&issue());
    let mut tap = MockTap::of_circuit(&challenge, TestCircuit::MastercardCda);
    tap.generate_ac.as_mut().unwrap().cdol1_data.resize(TRANSACTION_DATA_MAX_BYTE_LEN, 0);
    let error = prove_tap_without_bin_table(&challenge, &tap).unwrap_err();
    assert!(
        matches!(error, Error::InvalidCardData("variable-length data exceeds the circuit's bound")),
        "{error}"
    );
}

#[test]
fn invalid_card_auth_related_data_does_not_make_a_card() {
    const FDDA_VERSION: u8 = 1;
    const WRONG_LENGTH: &str = "card authentication related data (9F69) must be 5 to 16 bytes";
    const WRONG_VERSION: &str = "the fDDA version in 9F69 must be 1";

    let mut tap = MockTap::of_circuit(&receive(&issue()), TestCircuit::VisaFdda);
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
        let mut tap = MockTap::of_circuit(&challenge, TestCircuit::MastercardDda);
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
    for (circuit, expected_attributes, expected_brand_name) in [
        (
            TestCircuit::VisaFdda,
            DisclosedAttributes {
                numeric_country_code: CountryCode::from_u16(999),
                card_type: Some(CardType::Credit),
                brand_code: BrandCode::from_u8(2),
                commercial: Some(false),
            },
            "VISA",
        ),
        (
            TestCircuit::MastercardDda,
            DisclosedAttributes {
                numeric_country_code: CountryCode::from_u16(998),
                card_type: Some(CardType::Prepaid),
                brand_code: BrandCode::from_u8(1),
                commercial: Some(true),
            },
            "MASTERCARD",
        ),
        (
            TestCircuit::MastercardCda,
            DisclosedAttributes {
                numeric_country_code: CountryCode::from_u16(996),
                card_type: Some(CardType::Credit),
                brand_code: BrandCode::from_u8(1),
                commercial: Some(false),
            },
            "MASTERCARD",
        ),
    ] {
        let disclosed = prove_and_verify(issue_requesting(RequestedAttributes::ALL), circuit).disclosed_attributes;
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
        assert_eq!(prove_and_verify(issued, TestCircuit::VisaFdda).disclosed_attributes, expected_attributes);
    }
}

#[test]
fn disclosure_needs_the_challenges_bin_table() {
    let prove_with_bin_table = |issued: &Challenge<Issued>, table: Option<&BinTable>| {
        let received = receive(issued);
        let card = test_card(&received, TestCircuit::VisaFdda);
        CircuitKeys::of(TestCircuit::VisaFdda)
            .proving_key
            .prove(&received, &test_ca_key(TestCircuit::VisaFdda), &card, table)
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
    let altered = Challenge::from_bytes(&bytes, Origin::try_from(ORIGIN).unwrap(), today()).unwrap();
    assert_eq!(altered.requested_attributes(), Some(RequestedAttributes::COUNTRY));

    let proof = prove(&altered, TestCircuit::VisaFdda).unwrap();
    let error = verify(issued, TestCircuit::VisaFdda, &proof).unwrap_err();
    assert!(matches!(error, Error::PublicInputsMismatch), "{error}");
}

#[test]
fn forged_country_is_rejected() {
    let verify_forged_country = |issued: Challenge<Issued>, forged_country_code: u16| {
        let proof = prove(&receive(&issued), TestCircuit::VisaFdda).unwrap();
        let forged_proof = forged(&proof, |public_inputs| {
            let country_offset = public_inputs.len() - CIRCUIT_OUTPUT_COUNT;
            public_inputs[country_offset] = FieldElement::from(forged_country_code);
        });
        verify(issued, TestCircuit::VisaFdda, &forged_proof).unwrap_err()
    };

    let error = verify_forged_country(issue_requesting(RequestedAttributes::ALL), 840);
    assert!(matches!(error, Error::InvalidProof(_)), "{error}");
    let error = verify_forged_country(issue_requesting(RequestedAttributes::ALL), 1000);
    assert!(matches!(error, Error::PublicInputsMismatch), "out of range: {error}");
    let error = verify_forged_country(issue(), 5);
    assert!(matches!(error, Error::PublicInputsMismatch), "not requested: {error}");
}
