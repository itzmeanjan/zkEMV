use crate::card_chain::{
    CA_PUBKEY_BYTE_LEN, icc_pubkey_remainder_byte_len, ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN,
    issuer_pubkey_remainder_byte_len, ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN,
};

#[test]
fn issuer_key_that_fits_its_certificate_has_no_remainder() {
    assert_eq(issuer_pubkey_remainder_byte_len(1408 / 8), 0);
}

#[test]
fn issuer_key_that_fills_its_certificate_exactly_has_no_remainder() {
    assert_eq(issuer_pubkey_remainder_byte_len(CA_PUBKEY_BYTE_LEN - 36), 0);
}

#[test]
fn issuer_key_past_its_certificate_has_the_rest_as_remainder() {
    assert_eq(issuer_pubkey_remainder_byte_len(1920 / 8), 28);
}

#[test]
fn issuer_key_as_long_as_the_ca_key_has_the_longest_remainder() {
    assert_eq(
        issuer_pubkey_remainder_byte_len(CA_PUBKEY_BYTE_LEN),
        ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN,
    );
}

#[test]
fn icc_key_that_fits_its_certificate_has_no_remainder() {
    assert_eq(icc_pubkey_remainder_byte_len(1408 / 8, 1024 / 8), 0);
    assert_eq(icc_pubkey_remainder_byte_len(1920 / 8, 1152 / 8), 0);
}

#[test]
fn icc_key_that_fills_its_certificate_exactly_has_no_remainder() {
    assert_eq(icc_pubkey_remainder_byte_len(1408 / 8, 1408 / 8 - 42), 0);
}

#[test]
fn icc_key_past_its_certificate_has_the_rest_as_remainder() {
    assert_eq(icc_pubkey_remainder_byte_len(1408 / 8, 1152 / 8), 10);
}

#[test]
fn icc_key_as_long_as_the_issuer_key_has_the_longest_remainder() {
    assert_eq(
        icc_pubkey_remainder_byte_len(CA_PUBKEY_BYTE_LEN, CA_PUBKEY_BYTE_LEN),
        ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN,
    );
}
