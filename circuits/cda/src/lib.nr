use emv::{BinMembership, Certificates, Challenge, FMT_SDAD_DDA, Revealed, TrustAnchors};

pub struct Card<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32> {
    pub certificates: Certificates<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    pub signed_dynamic_app_data: [u8; ICC_PUBKEY_BYTE_LEN],
}

/// EMV Book 2 section 6.6.2, steps 1 to 5 and 7 to 9. The steps that protect the payment are not
/// checked: the cryptogram information data (6) and the transaction data hash code (10 to 12).
pub fn verify<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32>(
    trust_anchors: TrustAnchors,
    challenge: Challenge,
    card: Card<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    bin_membership: BinMembership,
) -> Revealed {
    card
        .certificates
        .icc_key(trust_anchors.ca_modulus, challenge.today_yymm)
        .recover_data_from_sdad(card.signed_dynamic_app_data)
        .with_application_cryptogram()
        .verify_dynamic_signature([FMT_SDAD_DDA], challenge.nonce, BoundedVec::<u8, 0>::new())
        .reveal(trust_anchors.bin_root, challenge, bin_membership)
}
