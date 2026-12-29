use emv::{
    assert_cdol1_start, BinMembership, Certificates, Challenge, FMT_SDAD_DDA, Revealed,
    TrustAnchors,
};

pub struct Card<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32, let TRANSACTION_DATA_MAX_BYTE_LEN: u32> {
    pub certificates: Certificates<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    pub signed_dynamic_app_data: [u8; ICC_PUBKEY_BYTE_LEN],
    pub transaction_data: BoundedVec<u8, TRANSACTION_DATA_MAX_BYTE_LEN>,
}

pub fn verify<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32, let TRANSACTION_DATA_MAX_BYTE_LEN: u32>(
    trust_anchors: TrustAnchors,
    challenge: Challenge,
    card: Card<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN, TRANSACTION_DATA_MAX_BYTE_LEN>,
    bin_membership: BinMembership,
) -> Revealed {
    assert_cdol1_start(card.certificates.static_data_to_authenticate);

    card
        .certificates
        .icc_key(trust_anchors.ca_modulus, challenge.today_yymm)
        .recover_data_from_sdad(card.signed_dynamic_app_data)
        .verify_transaction_data(card.transaction_data)
        .verify_dynamic_signature([FMT_SDAD_DDA], challenge.nonce, BoundedVec::<u8, 0>::new())
        .reveal(trust_anchors.bin_root, challenge, bin_membership)
}
