//! Visa contactless card, fast Dynamic Data Authentication (fDDA): proves a genuine Visa chip signed the verifier's nonce.

mod tests;

use emv::{
    AMOUNT_AUTHORISED_BYTE_LEN, BinMembership, BITS_PER_BYTE, Certificates, Challenge, concat, CURRENCY_CODE_BYTE_LEN, FMT_SDAD_DDA,
    icc_pubkey_remainder_byte_len, issuer_pubkey_remainder_byte_len, Revealed, TrustAnchors,
};

/// Book C-3 annex C: the card signs format 05 for offline requests, and 95 for online requests at special purpose readers.
global VISA_FMT_SDAD_FDDA: u8 = 0x95;
global CARD_AUTH_RELATED_DATA_BYTE_LEN: u32 = 7;

global ISSUER_PUBKEY_BIT_LEN: u32 = 1408;
global ISSUER_PUBKEY_BYTE_LEN: u32 = ISSUER_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32 = issuer_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN);

global ICC_PUBKEY_BIT_LEN: u32 = 1024;
global ICC_PUBKEY_BYTE_LEN: u32 = ICC_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ICC_PUBKEY_REMAINDER_BYTE_LEN: u32 = icc_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN, ICC_PUBKEY_BYTE_LEN);

global STATIC_DATA_MAX_BYTE_LEN: u32 = 256;

pub struct Transaction {
    pub amount_authorised: [u8; AMOUNT_AUTHORISED_BYTE_LEN],
    pub currency_code: [u8; CURRENCY_CODE_BYTE_LEN],
}

pub struct Card {
    pub certificates: Certificates<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    pub signed_dynamic_app_data: [u8; ICC_PUBKEY_BYTE_LEN],
    pub card_auth_related_data: [u8; CARD_AUTH_RELATED_DATA_BYTE_LEN],
}

fn main(trust_anchors: pub TrustAnchors, challenge: pub Challenge, transaction: pub Transaction, card: Card, bin_membership: BinMembership) -> pub Revealed {
    // Book C-3 table C-1, in place of the DDOL.
    let terminal_data_after_nonce = concat(
        concat(transaction.amount_authorised, transaction.currency_code),
        card.card_auth_related_data,
    );
    dda::verify(
        trust_anchors,
        challenge,
        dda::Card { certificates: card.certificates, signed_dynamic_app_data: card.signed_dynamic_app_data },
        [VISA_FMT_SDAD_FDDA, FMT_SDAD_DDA],
        terminal_data_after_nonce,
        bin_membership,
    )
}
