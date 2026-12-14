use std::sync::OnceLock;

use emv::{
    BinTable, CaTable, Card, CardType, Challenge, Context, Disclosed, Disclosure, Error, Issued, MastercardDda, Nullifier, Proof, ProvingKey, Received, Scheme,
    VerifyingKey, YearMonth, prepare,
};
use provekit_common::{FieldElement, NoirProof, file};

mod common;
use common::{
    issue,
    mock::{tap, tap_fixture},
    receive, today,
};

const SCHEMES: [Scheme; 2] = [Scheme::VisaFdda, Scheme::MastercardDda];

/// Keys go through a bytes round trip, so every test also covers key serialization.
fn keys(scheme: Scheme) -> &'static (ProvingKey, VerifyingKey) {
    static VISA: OnceLock<(ProvingKey, VerifyingKey)> = OnceLock::new();
    static MASTERCARD: OnceLock<(ProvingKey, VerifyingKey)> = OnceLock::new();

    let cell = match scheme {
        Scheme::VisaFdda => &VISA,
        Scheme::MastercardDda => &MASTERCARD,
    };
    cell.get_or_init(|| {
        let (pk, vk) = prepare(&common::mock::compiled(scheme)).unwrap();

        let pk = ProvingKey::from_bytes(&pk.to_bytes().unwrap()).unwrap();
        let vk = VerifyingKey::from_bytes(&vk.to_bytes().unwrap()).unwrap();

        assert_eq!((pk.scheme(), vk.scheme()), (scheme, scheme));
        (pk, vk)
    })
}

/// The synthetic BIN table: one range per synthetic tap's BIN.
fn bins() -> &'static BinTable {
    static TABLE: OnceLock<BinTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        let path = format!("{}/fixtures/bin-table.json", common::mock::circuits());
        BinTable::from_json(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
    })
}

/// Proofs go through a bytes round trip, so every test also covers proof serialization.
fn prove(challenge: &Challenge<Received>, scheme: Scheme) -> emv::Result<Proof> {
    let (ca, card) = tap(challenge, scheme);
    let proof = keys(scheme).0.prove(challenge, &ca, &card, Some(bins()))?;
    Proof::from_bytes(&proof.to_bytes()?)
}

/// A proof whose issued challenge is gone, so no challenge can verify it.
fn stale_proof(scheme: Scheme) -> &'static (Challenge<Received>, Proof) {
    static VISA: OnceLock<(Challenge<Received>, Proof)> = OnceLock::new();
    static MASTERCARD: OnceLock<(Challenge<Received>, Proof)> = OnceLock::new();
    let cell = match scheme {
        Scheme::VisaFdda => &VISA,
        Scheme::MastercardDda => &MASTERCARD,
    };
    cell.get_or_init(|| {
        let challenge = receive(&issue(today()));
        let proof = prove(&challenge, scheme).unwrap();
        (challenge, proof)
    })
}

#[test]
fn fresh_challenge_proves_and_verifies() {
    for scheme in SCHEMES {
        let issued = issue(today());
        let received = receive(&issued);
        let proof = prove(&received, scheme).unwrap();
        keys(scheme).1.verify(issued, &tap(&received, scheme).0, &proof).unwrap();
    }
}

fn icc_modulus(scheme: Scheme) -> Vec<u8> {
    fixture_icc_modulus(common::mock::package(scheme))
}

fn fixture_icc_modulus(fixture: &str) -> Vec<u8> {
    let path = format!("{}/fixtures/{fixture}.json", common::mock::circuits());
    common::mock::unhex(&common::mock::read_json(&path)["testIccKey"]["modulus"])
}

/// A Visa card whose ICC certificate also signs static data, and whose SDAD has format 05.
#[test]
fn visa_card_with_static_data_proves_and_verifies() {
    let issued = disclosing(Disclosure::ALL);
    let expected = issued.nullifier_of(&fixture_icc_modulus("visa_fdda_oda")).unwrap();
    let received = receive(&issued);
    let (ca, card) = tap_fixture(&received, "visa_fdda_oda");
    let Card::VisaFdda(visa) = &card else { unreachable!() };
    assert!(!visa.certificates.static_data_to_authenticate.is_empty());
    let proof = keys(Scheme::VisaFdda).0.prove(&received, &ca, &card, Some(bins())).unwrap();
    let verified = keys(Scheme::VisaFdda).1.verify(issued, &ca, &proof).unwrap();
    assert_eq!(verified.nullifier, expected);
    // The fixture generator's `KINDS`: this tap's BIN is its own range.
    assert_eq!(
        verified.bin,
        Disclosed {
            country: Some(997),
            card_type: Some(CardType::Debit),
            brand: Some(2),
            commercial: Some(false),
        }
    );
}

fn session(scheme: Scheme, issued: Challenge<Issued>) -> Nullifier {
    let received = receive(&issued);
    let proof = prove(&received, scheme).unwrap();
    keys(scheme).1.verify(issued, &tap(&received, scheme).0, &proof).unwrap().nullifier
}

fn in_context(name: &str) -> Challenge<Issued> {
    issue(today()).with_context(Context::try_from(name).unwrap())
}

/// The circuit's nullifier equals the host's.
#[test]
fn nullifier_is_the_cards_at_the_origin_and_context() {
    for scheme in SCHEMES {
        for issued in [issue(today()), in_context("poll-a")] {
            let expected = issued.nullifier_of(&icc_modulus(scheme)).unwrap();
            assert_eq!(session(scheme, issued), expected);
        }
    }
}

#[test]
fn nullifier_repeats_only_within_a_context() {
    let origin = session(Scheme::VisaFdda, issue(today()));
    assert_eq!(session(Scheme::VisaFdda, issue(today())), origin);

    let (poll_a, poll_b) = (session(Scheme::VisaFdda, in_context("poll-a")), session(Scheme::VisaFdda, in_context("poll-b")));
    assert_eq!(session(Scheme::VisaFdda, in_context("poll-a")), poll_a);
    assert_ne!(poll_a, poll_b);
    assert_ne!(poll_a, origin);
}

/// E.g. a prover relaying another verifier's challenge.
#[test]
fn proof_for_another_origin_is_rejected() {
    for issued in [issue(today()), in_context("poll-a")] {
        let elsewhere = Challenge::from_bytes(&issued.to_bytes(), "other.example").unwrap();
        let proof = prove(&elsewhere, Scheme::VisaFdda).unwrap();
        let err = keys(Scheme::VisaFdda)
            .1
            .verify(issued, &tap(&elsewhere, Scheme::VisaFdda).0, &proof)
            .unwrap_err();
        assert!(matches!(err, Error::PublicInputsMismatch), "{err}");
    }
}

/// The nullifier is the proof's last public input; ProveKit binds it like the others.
#[test]
fn forged_nullifier_is_rejected() {
    let issued = issue(today());
    let received = receive(&issued);
    let mut forged: NoirProof = file::deserialize(&prove(&received, Scheme::VisaFdda).unwrap().to_bytes().unwrap()).unwrap();
    if let Some(n) = forged.public_inputs.0.last_mut() {
        *n += FieldElement::from(1u8);
    }
    let forged = Proof::from_bytes(&file::serialize(&forged).unwrap()).unwrap();
    let err = keys(Scheme::VisaFdda)
        .1
        .verify(issued, &tap(&received, Scheme::VisaFdda).0, &forged)
        .unwrap_err();
    assert!(matches!(err, Error::ProveKit(_)), "{err}");
}

/// Both synthetic certificates expire in December 2049 (the fixture
/// generator's `CERT_EXPIRY_MMYY`).
#[test]
fn certificates_are_valid_through_their_expiry_month() {
    for scheme in SCHEMES {
        let issued = issue(YearMonth::new(2049, 12).unwrap());
        let received = receive(&issued);
        let proof = prove(&received, scheme).unwrap();
        keys(scheme).1.verify(issued, &tap(&received, scheme).0, &proof).unwrap();

        let err = prove(&receive(&issue(YearMonth::new(2050, 1).unwrap())), scheme).unwrap_err();
        assert!(matches!(err, Error::ProveKit(_)), "{err}");
    }
}

#[test]
fn proof_for_another_challenge_is_rejected() {
    for scheme in SCHEMES {
        let (challenge, proof) = stale_proof(scheme);
        let err = keys(scheme).1.verify(issue(today()), &tap(challenge, scheme).0, proof).unwrap_err();
        assert!(matches!(err, Error::PublicInputsMismatch), "{err}");
    }
}

/// The card signs whatever the prover sends it, so a prover can answer an altered
/// challenge; the verifier must reject that proof.
#[test]
fn altered_challenge_is_rejected() {
    // Offsets in `Challenge::to_bytes`: nonce 0..4, year 4, month 5. Each alteration keeps
    // the bytes a valid challenge.
    let alterations = [
        (Scheme::VisaFdda, 0),
        (Scheme::VisaFdda, 5),
        (Scheme::MastercardDda, 3),
        (Scheme::MastercardDda, 4),
    ];
    for (scheme, at) in alterations {
        let issued = issue(today());
        let mut bytes = issued.to_bytes();
        bytes[at] ^= 1;
        let altered = Challenge::from_bytes(&bytes, common::ORIGIN).unwrap();
        let proof = prove(&altered, scheme).unwrap();
        let err = keys(scheme).1.verify(issued, &tap(&altered, scheme).0, &proof).unwrap_err();
        assert!(matches!(err, Error::PublicInputsMismatch), "{scheme:?} byte {at}: {err}");
    }
}

/// Real keys from the repository's CA key table, which the synthetic taps don't chain to.
fn data_table() -> CaTable {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../resources/data/certificate-authority-public-keys.json");
    CaTable::from_json(&std::fs::read(path).unwrap()).unwrap()
}

/// The proof is under the test CA key; the verifier's table maps the card's RID and `8F`
/// to Visa's real key `09` instead.
#[test]
fn other_ca_key_is_rejected() {
    let issued = issue(today());
    let received = receive(&issued);
    let proof = prove(&received, Scheme::VisaFdda).unwrap();
    let visa_09 = data_table().lookup(&issued, Scheme::VisaFdda.rid(), 0x09).unwrap();
    let err = keys(Scheme::VisaFdda).1.verify(issued, &visa_09, &proof).unwrap_err();
    assert!(matches!(err, Error::PublicInputsMismatch), "{err}");
}

/// `verify` re-checks the key against its own challenge, whatever challenge it was looked
/// up for.
#[test]
fn ca_key_must_fit_the_verified_challenge() {
    let (_, proof) = stale_proof(Scheme::MastercardDda);
    // Mastercard `06` expires 2028-12-31 in the repository's CA key table.
    let ca = data_table()
        .lookup(&issue(YearMonth::new(2028, 12).unwrap()), Scheme::MastercardDda.rid(), 0x06)
        .unwrap();
    let month = YearMonth::new(2029, 1).unwrap();
    let err = keys(Scheme::MastercardDda).1.verify(issue(month), &ca, proof).unwrap_err();
    assert!(matches!(err, Error::CaKey(_)), "{err}");

    let challenge = receive(&issue(month));
    let card = tap(&challenge, Scheme::MastercardDda).1;
    let err = keys(Scheme::MastercardDda).0.prove(&challenge, &ca, &card, None).unwrap_err();
    assert!(matches!(err, Error::CaKey(_)), "{err}");
}

#[test]
fn proof_is_rejected_by_other_schemes_key() {
    let issued = issue(today());
    let received = receive(&issued);
    let proof = prove(&received, Scheme::VisaFdda).unwrap();
    let ca = tap(&received, Scheme::MastercardDda).0;
    assert!(keys(Scheme::MastercardDda).1.verify(issued, &ca, &proof).is_err());
}

/// Rewriting the public inputs a proof carries, to match another challenge, must break
/// the proof itself: ProveKit binds them into the transcript.
#[test]
fn forged_public_inputs_are_rejected() {
    let (challenge, proof) = stale_proof(Scheme::MastercardDda);
    let issued = issue(today());
    // After `trust_anchors`: the CA modulus's 17 limbs and the BIN root.
    let nonce_at = 18;
    let mut forged: NoirProof = file::deserialize(&proof.to_bytes().unwrap()).unwrap();
    for (i, &b) in issued.nonce().iter().enumerate() {
        forged.public_inputs.0[nonce_at + i] = FieldElement::from(b);
    }
    let forged = Proof::from_bytes(&file::serialize(&forged).unwrap()).unwrap();

    let err = keys(Scheme::MastercardDda)
        .1
        .verify(issued, &tap(challenge, Scheme::MastercardDda).0, &forged)
        .unwrap_err();
    assert!(matches!(err, Error::ProveKit(_)), "{err}");
}

/// The CA key's RID decides the scheme; a key of another scheme is refused before ProveKit runs.
#[test]
fn ca_key_of_other_scheme_is_refused() {
    let (challenge, proof) = stale_proof(Scheme::MastercardDda);
    let (ca, card) = tap(challenge, Scheme::MastercardDda);
    let err = keys(Scheme::VisaFdda).0.prove(challenge, &ca, &card, None).unwrap_err();
    assert!(matches!(err, Error::SchemeMismatch { .. }), "{err}");

    let err = keys(Scheme::VisaFdda).1.verify(issue(today()), &ca, proof).unwrap_err();
    assert!(matches!(err, Error::SchemeMismatch { .. }), "{err}");

    let visa_09 = data_table().lookup(&issue(today()), Scheme::VisaFdda.rid(), 0x09).unwrap();
    let err = keys(Scheme::MastercardDda).1.verify(issue(today()), &visa_09, proof).unwrap_err();
    assert!(matches!(err, Error::SchemeMismatch { .. }), "{err}");
}

#[test]
fn card_of_other_scheme_is_refused() {
    let challenge = receive(&issue(today()));
    let ca = tap(&challenge, Scheme::VisaFdda).0;
    let card = tap(&challenge, Scheme::MastercardDda).1;
    let err = keys(Scheme::VisaFdda).0.prove(&challenge, &ca, &card, None).unwrap_err();
    assert!(matches!(err, Error::SchemeMismatch { .. }), "{err}");
}

#[test]
fn tampered_card_cannot_be_proved() {
    let challenge = receive(&issue(today()));
    let (ca, mut card) = tap(&challenge, Scheme::VisaFdda);
    let Card::VisaFdda(c) = &mut card else { unreachable!() };
    c.signed_dynamic_app_data[64] ^= 1;
    assert!(keys(Scheme::VisaFdda).0.prove(&challenge, &ca, &card, None).is_err());
}

#[test]
fn malformed_bytes_are_errors() {
    for bytes in [&[][..], &[0; 64][..], &stale_proof(Scheme::VisaFdda).1.to_bytes().unwrap()[..100]] {
        assert!(ProvingKey::from_bytes(bytes).is_err());
        assert!(VerifyingKey::from_bytes(bytes).is_err());
        assert!(Proof::from_bytes(bytes).is_err());
    }
}

#[test]
fn visa_static_data_over_the_bound_is_an_error() {
    let challenge = receive(&issue(today()));
    let (ca, mut card) = tap(&challenge, Scheme::VisaFdda);
    let Card::VisaFdda(c) = &mut card else { unreachable!() };
    c.certificates.static_data_to_authenticate = vec![0; 257];
    let err = keys(Scheme::VisaFdda).0.prove(&challenge, &ca, &card, None).unwrap_err();
    assert!(matches!(err, Error::Card(_)), "{err}");
}

#[test]
fn wrong_length_card_fields_are_errors() {
    let challenge = receive(&issue(today()));
    let (ca, card) = tap(&challenge, Scheme::MastercardDda);
    let Card::MastercardDda(c) = card else { unreachable!() };
    let mutations: [fn(&mut MastercardDda); 5] = [
        |c| c.certificates.issuer_pubkey_cert.truncate(10),
        |c| c.certificates.icc_pubkey_cert.clear(),
        |c| c.certificates.issuer_pubkey_remainder.clear(),
        |c| c.signed_dynamic_app_data.truncate(100),
        |c| c.certificates.static_data_to_authenticate = vec![0; 300],
    ];
    for mutate in mutations {
        let mut c = c.clone();
        mutate(&mut c);
        assert!(keys(Scheme::MastercardDda).0.prove(&challenge, &ca, &Card::MastercardDda(c), None).is_err());
    }
}

fn disclosing(disclosure: Disclosure) -> Challenge<Issued> {
    issue(today()).disclose(bins().root(), disclosure)
}

/// The fixture generator's `KINDS`; brand codes index the fixture's brand list.
fn synthetic_attributes(scheme: Scheme) -> (Disclosed, &'static str) {
    match scheme {
        Scheme::VisaFdda => (
            Disclosed {
                country: Some(999),
                card_type: Some(CardType::Credit),
                brand: Some(2),
                commercial: Some(false),
            },
            "VISA",
        ),
        Scheme::MastercardDda => (
            Disclosed {
                country: Some(998),
                card_type: Some(CardType::Prepaid),
                brand: Some(1),
                commercial: Some(true),
            },
            "MASTERCARD",
        ),
    }
}

#[test]
fn bin_attributes_are_disclosed() {
    for scheme in SCHEMES {
        let issued = disclosing(Disclosure::ALL);
        let received = receive(&issued);
        assert_eq!((received.disclosure(), received.bin_root()), (Disclosure::ALL, Some(bins().root())));
        let proof = prove(&received, scheme).unwrap();
        let verified = keys(scheme).1.verify(issued, &tap(&received, scheme).0, &proof).unwrap();
        let (expected, brand) = synthetic_attributes(scheme);
        assert_eq!(verified.bin, expected);
        assert_eq!(bins().brand(verified.bin.brand.unwrap()), Some(brand));
    }
}

#[test]
fn only_asked_attributes_are_disclosed() {
    let cases = [
        (
            Disclosure::CARD_TYPE | Disclosure::COMMERCIAL,
            Disclosed {
                card_type: Some(CardType::Credit),
                commercial: Some(false),
                ..Disclosed::default()
            },
        ),
        (Disclosure::NONE, Disclosed::default()),
    ];
    for (disclosure, expected) in cases {
        let issued = disclosing(disclosure);
        let received = receive(&issued);
        let proof = prove(&received, Scheme::VisaFdda).unwrap();
        assert_eq!(
            keys(Scheme::VisaFdda)
                .1
                .verify(issued, &tap(&received, Scheme::VisaFdda).0, &proof)
                .unwrap()
                .bin,
            expected
        );
    }
}

#[test]
fn disclosure_needs_the_challenges_bin_table() {
    let pk = &keys(Scheme::VisaFdda).0;
    let received = receive(&disclosing(Disclosure::ALL));
    let (ca, card) = tap(&received, Scheme::VisaFdda);
    let err = pk.prove(&received, &ca, &card, None).unwrap_err();
    assert!(matches!(err, Error::BinTable(_)), "{err}");

    // Without the Visa tap's range, in slot 0.
    let mut other = bins().clone();
    other.remove(0).unwrap();
    let err = pk.prove(&received, &ca, &card, Some(&other)).unwrap_err();
    assert!(matches!(err, Error::BinTable(_)), "{err}");

    let received = receive(&issue(today()).disclose(other.root(), Disclosure::COUNTRY));
    let (ca, card) = tap(&received, Scheme::VisaFdda);
    let err = pk.prove(&received, &ca, &card, Some(&other)).unwrap_err();
    assert!(matches!(err, Error::UnknownBin), "{err}");
}

/// The prover answers a challenge that asks for less.
#[test]
fn altered_disclosure_is_rejected() {
    let issued = disclosing(Disclosure::ALL);
    let mut bytes = issued.to_bytes();
    // The disclosure byte precedes the 32-byte root; bit 0 is the country.
    let at = bytes.len() - 33;
    bytes[at] = 1;
    let altered = Challenge::from_bytes(&bytes, common::ORIGIN).unwrap();
    assert_eq!(altered.disclosure(), Disclosure::COUNTRY);
    let proof = prove(&altered, Scheme::VisaFdda).unwrap();
    let err = keys(Scheme::VisaFdda).1.verify(issued, &tap(&altered, Scheme::VisaFdda).0, &proof).unwrap_err();
    assert!(matches!(err, Error::PublicInputsMismatch), "{err}");
}

/// The circuit's outputs are the last five public inputs: country, card type, brand,
/// commercial, nullifier.
#[test]
fn forged_bin_attributes_are_rejected() {
    let forge = |disclosure, add: u8| {
        let issued = disclosing(disclosure);
        let received = receive(&issued);
        let mut forged: NoirProof = file::deserialize(&prove(&received, Scheme::VisaFdda).unwrap().to_bytes().unwrap()).unwrap();
        let inputs = &mut forged.public_inputs.0;
        let country = inputs.len() - 5;
        inputs[country] += FieldElement::from(add);
        let forged = Proof::from_bytes(&file::serialize(&forged).unwrap()).unwrap();
        keys(Scheme::VisaFdda)
            .1
            .verify(issued, &tap(&received, Scheme::VisaFdda).0, &forged)
            .unwrap_err()
    };
    let err = forge(Disclosure::ALL, 1);
    assert!(matches!(err, Error::ProveKit(_)), "{err}");
    // An attribute not asked for must be 0.
    let err = forge(Disclosure::NONE, 5);
    assert!(matches!(err, Error::PublicInputsMismatch), "{err}");
}
