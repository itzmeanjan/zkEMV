//! Visa contactless card, fast Dynamic Data Authentication (fDDA): proves a genuine Visa chip signed the verifier's nonce.

mod tests;

use emv::{BinMembership, BITS_PER_BYTE, Challenge, icc_pubkey_remainder_byte_len, issuer_pubkey_remainder_byte_len, Revealed, TrustAnchors};
use fdda::Transaction;

global ISSUER_PUBKEY_BIT_LEN: u32 = 1408;
global ISSUER_PUBKEY_BYTE_LEN: u32 = ISSUER_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32 = issuer_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN);

global ICC_PUBKEY_BIT_LEN: u32 = 1024;
global ICC_PUBKEY_BYTE_LEN: u32 = ICC_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ICC_PUBKEY_REMAINDER_BYTE_LEN: u32 = icc_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN, ICC_PUBKEY_BYTE_LEN);

global STATIC_DATA_MAX_BYTE_LEN: u32 = 256;

pub type Card = fdda::Card<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>;

fn main(trust_anchors: pub TrustAnchors, challenge: pub Challenge, transaction: pub Transaction, card: Card, bin_membership: BinMembership) -> pub Revealed {
    fdda::verify(trust_anchors, challenge, transaction, card, bin_membership)
}
