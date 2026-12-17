use emv::{BinMembership, Certificates, Challenge, concat, Revealed, TrustAnchors};

pub struct Card<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32> {
    pub certificates: Certificates<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    pub signed_dynamic_app_data: [u8; ICC_PUBKEY_BYTE_LEN],
}

/// EMV Book 2 section 6.5.2.
pub fn verify<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32, let SDAD_FORMAT_COUNT: u32, let TERMINAL_DATA_AFTER_NONCE_BYTE_LEN: u32, let TERMINAL_DATA_TAIL_MAX_BYTE_LEN: u32>(
    trust_anchors: TrustAnchors,
    challenge: Challenge,
    card: Card<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    sdad_formats: [u8; SDAD_FORMAT_COUNT],
    terminal_data_after_nonce: [u8; TERMINAL_DATA_AFTER_NONCE_BYTE_LEN],
    terminal_data_tail: BoundedVec<u8, TERMINAL_DATA_TAIL_MAX_BYTE_LEN>,
    bin_membership: BinMembership,
) -> Revealed {
    card
        .certificates
        .icc_key(trust_anchors.ca_modulus, challenge.today_yymm)
        .recover_data_from_sdad(card.signed_dynamic_app_data)
        .verify_dynamic_signature(
            sdad_formats,
            concat(challenge.nonce, terminal_data_after_nonce),
            terminal_data_tail,
        )
        .reveal(trust_anchors.bin_root, challenge, bin_membership)
}
