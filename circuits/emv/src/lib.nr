//! EMV Book 2 offline data authentication:
//! CA key -> Issuer certificate -> ICC certificate -> SDAD
//!
//! Each RSA (e = 3) with ISO/IEC 9796-2 scheme 1 recovery and SHA-1.

mod bin_table;
mod bytes;
mod card_chain;
mod certificates;
mod interface;
mod nullifier;
mod policy;
mod rsa;
mod sha1;
mod tests;
mod transaction_data;

pub use bin_table::{BinAttributes, BinMembership};
pub use bytes::{BITS_PER_BYTE, concat, decode_hex};
pub use card_chain::{
    AMOUNT_AUTHORISED_BYTE_LEN, AuthenticatedCard, CA_PUBKEY_BYTE_LEN, CA_PUBKEY_LIMB_COUNT, CaKey,
    CURRENCY_CODE_BYTE_LEN, FMT_SDAD_DDA, icc_pubkey_remainder_byte_len,
    ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN, IccKey, IccPubkeyCertRecoveredData,
    ISSUER_CERT_KEY_SPACE_BYTE_LEN, issuer_pubkey_remainder_byte_len,
    ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN, IssuerKey, IssuerPubkeyCertRecoveredData, NONCE_BYTE_LEN,
    SdadRecoveredData,
};
pub use certificates::Certificates;
pub use interface::{Challenge, Revealed, TrustAnchors};
pub use nullifier::nullifier;
pub use transaction_data::assert_cdol1_start;
