use std::collections::HashSet;

use emv::{BinRoot, CaKey, Challenge, Context, Error, Issued, Origin, Proof, RequestedAttributes, Result, Verified, VerifyingKey, YearMonth};

#[path = "common/session.rs"]
mod session;
use session::{ORIGIN, issue, issue_in_month, receive, receive_at, today};

const OTHER_ORIGIN: &str = "other.example";

const NONCE_BYTE_LEN: usize = 4;
const YEAR_OFFSET: usize = NONCE_BYTE_LEN;
const MONTH_OFFSET: usize = YEAR_OFFSET + 1;
const CONTEXT_BYTE_LEN_OFFSET: usize = MONTH_OFFSET + 1;
const ATTRIBUTES_OFFSET_WITHOUT_CONTEXT: usize = CONTEXT_BYTE_LEN_OFFSET + 1;
const BIN_ROOT_BYTE_LEN: usize = 32;

const COUNTRY_ATTRIBUTE_BIT: u8 = 1 << 0;
const UNKNOWN_ATTRIBUTE_BIT: u8 = 1 << 4;
const NON_UTF8_BYTE: u8 = 0xFF;

fn issue_in_context(name: &str) -> Challenge<Issued> {
    issue().with_context(Context::try_from(name).unwrap())
}

fn bin_root(last_byte: u8) -> BinRoot {
    let mut bytes = [0; BIN_ROOT_BYTE_LEN];
    bytes[BIN_ROOT_BYTE_LEN - 1] = last_byte;
    BinRoot::from_be_bytes(bytes).unwrap()
}

fn with_byte(challenge: &[u8], offset: usize, value: u8) -> Vec<u8> {
    let mut altered = challenge.to_vec();
    altered[offset] = value;
    altered
}

fn malformation(challenge: &[u8]) -> &'static str {
    match Challenge::from_bytes(challenge, Origin::try_from(ORIGIN).unwrap(), today()) {
        Err(Error::MalformedChallenge(reason)) => reason,
        Err(other) => panic!("{challenge:02x?}: {other}"),
        Ok(_) => panic!("{challenge:02x?}: accepted"),
    }
}

#[test]
fn year_month_accepts_2000_to_2099() {
    for (year, month) in [(2000, 1), (2026, 9), (2049, 12), (2099, 12)] {
        assert!(YearMonth::new(year, month).is_ok(), "{year}-{month}");
    }
}

#[test]
fn year_months_order_chronologically() {
    let months = [(2000, 1), (2025, 12), (2026, 1), (2026, 2), (2099, 12)].map(|(year, month)| YearMonth::new(year, month).unwrap());
    assert!(months.is_sorted_by(|earlier, later| earlier < later));
}

#[test]
fn year_month_rejects_other_years_and_months() {
    let invalid = [(1999, 12), (2100, 1), (2255, 1), (0, 1), (u16::MAX, 1), (2026, 0), (2026, 13), (2026, u8::MAX)];
    for (invalid_year, invalid_month) in invalid {
        let error = YearMonth::new(invalid_year, invalid_month).unwrap_err();
        assert!(
            matches!(error, Error::InvalidYearMonth { year, month } if (year, month) == (invalid_year, invalid_month)),
            "{error}"
        );
    }
}

#[test]
fn challenge_round_trips() {
    let issued = issue();
    let received = receive(&issued);
    assert_eq!(received.nonce(), issued.nonce());
    assert_eq!(received.current_month(), issued.current_month());
}

#[test]
fn context_round_trips() {
    let longest = "x".repeat(255);
    assert_eq!(receive(&issue()).context(), None);
    for name in ["poll-2026-10", "é", longest.as_str()] {
        let received = receive(&issue_in_context(name));
        assert_eq!(received.context().map(AsRef::as_ref), Some(name));
    }
}

#[test]
fn context_must_be_1_to_255_bytes() {
    for name in [String::new(), "x".repeat(256)] {
        assert!(matches!(Context::try_from(name.as_str()), Err(Error::InvalidContextLength)));
    }
}

#[test]
fn nullifier_derives_from_origin_and_context() {
    let icc_modulus = [0x80; 128];
    let nullifier_at = |issued: &Challenge<Issued>, origin| receive_at(issued, origin).nullifier_of(&icc_modulus).unwrap();

    let without_context = issue();
    assert_eq!(without_context.nullifier_of(&icc_modulus), Some(nullifier_at(&without_context, ORIGIN)));
    assert_ne!(nullifier_at(&without_context, ORIGIN), nullifier_at(&without_context, OTHER_ORIGIN));

    let (poll_a, poll_b) = (issue_in_context("poll-a"), issue_in_context("poll-b"));
    assert_eq!(poll_a.nullifier_of(&icc_modulus), Some(nullifier_at(&poll_a, ORIGIN)));
    assert_ne!(nullifier_at(&poll_a, ORIGIN), nullifier_at(&poll_b, ORIGIN));
    assert_ne!(nullifier_at(&poll_a, ORIGIN), nullifier_at(&without_context, ORIGIN));
    assert_ne!(nullifier_at(&poll_a, ORIGIN), nullifier_at(&poll_a, OTHER_ORIGIN));
}

#[test]
fn every_form_of_the_origin_gives_one_nullifier() -> Result<()> {
    let icc_modulus = [0x80; 128];
    for (issued_form, received_form) in [("example.com", "Example.com"), ("bücher.example", "xn--bcher-kva.example")] {
        let issued = Challenge::issue(Origin::try_from(issued_form)?, today())?;
        let nullifier = issued.nullifier_of(&icc_modulus);
        assert!(nullifier.is_some());
        assert_eq!(receive_at(&issued, received_form).nullifier_of(&icc_modulus), nullifier, "{issued_form}");
    }
    Ok(())
}

#[test]
fn nonces_are_fresh() {
    let nonces: HashSet<[u8; NONCE_BYTE_LEN]> = (0..16).map(|_| issue().nonce()).collect();
    assert_eq!(nonces.len(), 16);
}

#[test]
fn malformed_challenges_are_rejected() {
    let challenge = issue().to_bytes();
    let non_utf8_context = [&challenge[..CONTEXT_BYTE_LEN_OFFSET], &[1, NON_UTF8_BYTE], &[0]].concat();

    let cases = [
        ("truncated", Vec::new()),
        ("truncated", challenge[..NONCE_BYTE_LEN - 1].to_vec()),
        ("truncated", challenge[..challenge.len() - 1].to_vec()),
        ("truncated", with_byte(&challenge, CONTEXT_BYTE_LEN_OFFSET, 3)),
        ("truncated", with_byte(&challenge, ATTRIBUTES_OFFSET_WITHOUT_CONTEXT, COUNTRY_ATTRIBUTE_BIT)),
        ("trailing bytes", [&challenge[..], &[0]].concat()),
        ("context is not UTF-8", non_utf8_context),
        (
            "unknown requested attributes",
            with_byte(&challenge, ATTRIBUTES_OFFSET_WITHOUT_CONTEXT, UNKNOWN_ATTRIBUTE_BIT),
        ),
    ];
    for (expected_reason, malformed) in &cases {
        assert_eq!(malformation(malformed), *expected_reason, "{malformed:02x?}");
    }
}

#[test]
fn challenge_of_an_invalid_month_is_rejected() {
    let challenge = issue().to_bytes();
    for (offset, value) in [(MONTH_OFFSET, 0), (MONTH_OFFSET, 13), (YEAR_OFFSET, 100)] {
        let error = Challenge::from_bytes(&with_byte(&challenge, offset, value), Origin::try_from(ORIGIN).unwrap(), today()).unwrap_err();
        assert!(matches!(error, Error::InvalidYearMonth { .. }), "byte {offset} is {value}: {error}");
    }
}

#[test]
fn challenge_of_another_month_is_rejected() {
    for (year, month) in [(2026, 8), (2026, 10), (2025, 9), (2027, 9)] {
        let challenge = issue_in_month(YearMonth::new(year, month).unwrap()).to_bytes();
        let error = Challenge::from_bytes(&challenge, Origin::try_from(ORIGIN).unwrap(), today()).unwrap_err();
        assert!(matches!(error, Error::WrongMonth), "{year}-{month}: {error}");
    }
}

#[test]
fn requested_attributes_round_trip() {
    let without_request = receive(&issue());
    assert_eq!((without_request.requested_attributes(), without_request.bin_root()), (None, None));

    let requested = RequestedAttributes::COUNTRY | RequestedAttributes::COMMERCIAL;
    let received = receive(&issue().request_attributes(bin_root(7), requested));
    assert_eq!((received.requested_attributes(), received.bin_root()), (Some(requested), Some(bin_root(7))));
    assert!(requested.contains(RequestedAttributes::COUNTRY) && !requested.contains(RequestedAttributes::BRAND));
}

#[test]
fn bin_root_must_be_a_field_element() {
    let not_a_field_element = [0xFF; BIN_ROOT_BYTE_LEN];
    assert!(BinRoot::from_be_bytes(not_a_field_element).is_none());

    let challenge = issue().request_attributes(bin_root(7), RequestedAttributes::ALL).to_bytes();
    let before_bin_root = &challenge[..challenge.len() - BIN_ROOT_BYTE_LEN];
    let cases = [
        ("BIN root is not a field element", [before_bin_root, &not_a_field_element].concat()),
        ("truncated", challenge[..challenge.len() - 1].to_vec()),
        ("trailing bytes", [&challenge[..], &[0]].concat()),
    ];
    for (expected_reason, malformed) in &cases {
        assert_eq!(malformation(malformed), *expected_reason, "{malformed:02x?}");
    }
}

trait AmbiguousWhenClone<Marker> {
    const IS_NOT_CLONE: () = ();
}

struct CloneMarker;

impl<Checked> AmbiguousWhenClone<()> for Checked {}
impl<Checked: Clone> AmbiguousWhenClone<CloneMarker> for Checked {}

#[test]
fn issued_challenge_is_not_clone() {
    const { <Challenge<Issued> as AmbiguousWhenClone<_>>::IS_NOT_CLONE }
}

#[test]
fn verify_consumes_an_issued_challenge() {
    let _: fn(&VerifyingKey, Challenge<Issued>, &CaKey, &Proof) -> Result<Verified> = VerifyingKey::verify;
}
