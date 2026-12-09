//! Mastercard contactless card, DDA: proves a genuine Mastercard chip signed the verifier's nonce.

mod tests;

use emv::{BinMembership, BITS_PER_BYTE, Challenge, FMT_SDAD_DDA, icc_pubkey_remainder_byte_len, issuer_pubkey_remainder_byte_len, Revealed, TrustAnchors};

global ISSUER_PUBKEY_BIT_LEN: u32 = 1920;
global ISSUER_PUBKEY_BYTE_LEN: u32 = ISSUER_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32 = issuer_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN);

global ICC_PUBKEY_BIT_LEN: u32 = 1152;
global ICC_PUBKEY_BYTE_LEN: u32 = ICC_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ICC_PUBKEY_REMAINDER_BYTE_LEN: u32 = icc_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN, ICC_PUBKEY_BYTE_LEN);

global STATIC_DATA_MAX_BYTE_LEN: u32 = 256;

pub type Card = dda::Card<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>;

fn main(trust_anchors: pub TrustAnchors, challenge: pub Challenge, card: Card, bin_membership: BinMembership) -> pub Revealed {
    dda::verify(
        trust_anchors,
        challenge,
        card,
        [FMT_SDAD_DDA],
        [],
        bin_membership,
    )
}
