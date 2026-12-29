//! End-to-end tests on synthetic Mastercard CDA data.

mod vectors;

use crate::main;
use emv::{BinMembership, nullifier};
use vectors::{
    BIN_MEMBERSHIP, CARD, CHALLENGE, DDA_SIGNED_DYNAMIC_APP_DATA, ICC_MODULUS,
    LONGEST_ISSUER_APPLICATION_DATA_SIGNED_DYNAMIC_APP_DATA,
    LONGEST_ISSUER_APPLICATION_DATA_TRANSACTION_DATA,
    NO_ISSUER_APPLICATION_DATA_SIGNED_DYNAMIC_APP_DATA, NO_ISSUER_APPLICATION_DATA_TRANSACTION_DATA,
    ONE_CENT_SIGNED_DYNAMIC_APP_DATA, ONE_CENT_TRANSACTION_DATA, PDOL_SIGNED_DYNAMIC_APP_DATA,
    PDOL_TRANSACTION_DATA, TRUST_ANCHORS, US_DOLLAR_SIGNED_DYNAMIC_APP_DATA,
    US_DOLLAR_TRANSACTION_DATA,
};

#[test]
fn synthetic_tap_verifies() {
    let _ = main(TRUST_ANCHORS, CHALLENGE, CARD, BIN_MEMBERSHIP);
}

#[test]
fn nullifier_is_of_the_certified_icc_key() {
    assert_eq(
        main(TRUST_ANCHORS, CHALLENGE, CARD, BIN_MEMBERSHIP).nullifier,
        nullifier(ICC_MODULUS, CHALLENGE.scope),
    );
}

#[test]
fn nullifier_changes_with_scope() {
    let mut challenge = CHALLENGE;
    challenge.scope += 1;
    assert(
        main(TRUST_ANCHORS, challenge, CARD, BIN_MEMBERSHIP).nullifier
            != main(TRUST_ANCHORS, CHALLENGE, CARD, BIN_MEMBERSHIP).nullifier,
    );
}

#[test]
fn discloses_the_cards_bin_attributes() {
    let a = main(TRUST_ANCHORS, CHALLENGE, CARD, BIN_MEMBERSHIP).bin_attributes;
    assert_eq((a.country, a.card_type, a.brand, a.commercial), (996, 1, 1, false));
}

#[test]
fn nothing_disclosed_needs_no_bin_table() {
    let (mut trust_anchors, mut challenge) = (TRUST_ANCHORS, CHALLENGE);
    challenge.disclosure = 0;
    trust_anchors.bin_root = 0;

    let no_bin = BinMembership {
        low: 0,
        high: 0,
        country: 0,
        card_type: 0,
        brand: 0,
        commercial: false,
        slot: 0,
        siblings: [0; 24],
    };
    let revealed = main(trust_anchors, challenge, CARD, no_bin);
    let a = revealed.bin_attributes;

    assert_eq((a.country, a.card_type, a.brand, a.commercial), (0, 0, 0, false));
    assert_eq(revealed.nullifier, main(TRUST_ANCHORS, CHALLENGE, CARD, BIN_MEMBERSHIP).nullifier);
}

#[test(should_fail_with = "range is not in the BIN table")]
fn wrong_bin_root_fails() {
    let mut trust_anchors = TRUST_ANCHORS;
    trust_anchors.bin_root += 1;
    let _ = main(trust_anchors, CHALLENGE, CARD, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "range is not in the BIN table")]
fn changed_bin_attribute_fails() {
    let mut bin_membership = BIN_MEMBERSHIP;
    bin_membership.commercial = !bin_membership.commercial;
    let _ = main(TRUST_ANCHORS, CHALLENGE, CARD, bin_membership);
}

#[test(should_fail)]
fn range_without_the_pan_fails() {
    // The PAN's prefix is its range's low, so this excludes it; the leaf changes too.
    let mut bin_membership = BIN_MEMBERSHIP;
    bin_membership.low += 1;
    let _ = main(TRUST_ANCHORS, CHALLENGE, CARD, bin_membership);
}

#[test(should_fail_with = "recovered hash mismatch")]
fn wrong_nonce_fails() {
    let mut challenge = CHALLENGE;
    challenge.nonce[3] ^= 1;
    let _ = main(TRUST_ANCHORS, challenge, CARD, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "recovered hash mismatch")]
fn tampered_static_data_fails() {
    let mut card = CARD;
    let b = card.certificates.static_data_to_authenticate.get(10);
    card.certificates.static_data_to_authenticate.set(10, b ^ 1);
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "recovered hash mismatch")]
fn truncated_static_data_fails() {
    let mut card = CARD;
    let _ = card.certificates.static_data_to_authenticate.pop();
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail)]
fn tampered_issuer_pubkey_remainder_fails() {
    let mut card = CARD;
    card.certificates.issuer_pubkey_remainder[5] ^= 1;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail)]
fn tampered_signed_dynamic_app_data_fails() {
    let mut card = CARD;
    card.signed_dynamic_app_data[64] ^= 1;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "ICC dynamic data is too short for CDA")]
fn dda_signature_of_the_same_card_fails() {
    let mut card = CARD;
    card.signed_dynamic_app_data = DDA_SIGNED_DYNAMIC_APP_DATA;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

fn verify_with_transaction_data<let N: u32>(
    transaction_data: [u8; N],
    signed_dynamic_app_data: [u8; 144],
) {
    let mut card = CARD;
    card.transaction_data = BoundedVec::from_array(transaction_data);
    card.signed_dynamic_app_data = signed_dynamic_app_data;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test]
fn response_without_issuer_application_data_verifies() {
    verify_with_transaction_data(
        NO_ISSUER_APPLICATION_DATA_TRANSACTION_DATA,
        NO_ISSUER_APPLICATION_DATA_SIGNED_DYNAMIC_APP_DATA,
    );
}

#[test]
fn response_with_the_longest_issuer_application_data_verifies() {
    verify_with_transaction_data(
        LONGEST_ISSUER_APPLICATION_DATA_TRANSACTION_DATA,
        LONGEST_ISSUER_APPLICATION_DATA_SIGNED_DYNAMIC_APP_DATA,
    );
}

#[test(should_fail_with = "amount is not zero")]
fn signed_nonzero_amount_fails() {
    verify_with_transaction_data(ONE_CENT_TRANSACTION_DATA, ONE_CENT_SIGNED_DYNAMIC_APP_DATA);
}

#[test(should_fail_with = "currency code is not zero")]
fn signed_nonzero_currency_fails() {
    verify_with_transaction_data(
        US_DOLLAR_TRANSACTION_DATA,
        US_DOLLAR_SIGNED_DYNAMIC_APP_DATA,
    );
}

#[test(should_fail_with = "amount is not zero")]
fn signed_pdol_data_fails() {
    verify_with_transaction_data(PDOL_TRANSACTION_DATA, PDOL_SIGNED_DYNAMIC_APP_DATA);
}

#[test(should_fail_with = "transaction data hash mismatch")]
fn nonzero_amount_with_its_bytes_set_to_zero_fails() {
    let mut card = CARD;
    card.signed_dynamic_app_data = ONE_CENT_SIGNED_DYNAMIC_APP_DATA;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "transaction data hash mismatch")]
fn tampered_cdol1_data_fails() {
    let mut card = CARD;
    let b = card.transaction_data.get(42);
    card.transaction_data.set(42, b ^ 1);
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "transaction data hash mismatch")]
fn tampered_generate_ac_response_fails() {
    let mut card = CARD;
    let b = card.transaction_data.get(43);
    card.transaction_data.set(43, b ^ 1);
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "transaction data hash mismatch")]
fn truncated_transaction_data_fails() {
    let mut card = CARD;
    let _ = card.transaction_data.pop();
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "no supported CDOL1 in the signed static data")]
fn unsupported_cdol1_fails() {
    let mut card = CARD;
    let cdol1_amount_tag_offset = 33;
    card.certificates.static_data_to_authenticate.set(cdol1_amount_tag_offset, 0x5F);
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail)]
fn tampered_icc_pubkey_cert_fails() {
    let mut card = CARD;
    card.certificates.icc_pubkey_cert[64] ^= 1;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail)]
fn tampered_issuer_pubkey_cert_fails() {
    let mut card = CARD;
    card.certificates.issuer_pubkey_cert[64] ^= 1;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail)]
fn wrong_ca_key_fails() {
    let mut trust_anchors = TRUST_ANCHORS;
    trust_anchors.ca_modulus[0] += 2;
    let _ = main(trust_anchors, CHALLENGE, CARD, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "certificate expired")]
fn expired_fails() {
    let mut challenge = CHALLENGE;
    challenge.today_yymm = 5001;
    let _ = main(TRUST_ANCHORS, challenge, CARD, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "key remainder padding is not zero")]
fn nonzero_issuer_pubkey_remainder_padding_fails() {
    let mut card = CARD;
    card.certificates.issuer_pubkey_remainder[35] = 1;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}

#[test(should_fail_with = "key remainder padding is not zero")]
fn nonzero_icc_pubkey_remainder_padding_fails() {
    let mut card = CARD;
    card.certificates.icc_pubkey_remainder[41] = 1;
    let _ = main(TRUST_ANCHORS, CHALLENGE, card, BIN_MEMBERSHIP);
}
