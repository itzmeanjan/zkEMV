use emv::{AMOUNT_AUTHORISED_BYTE_LEN, BinMembership, Certificates, Challenge, concat, CURRENCY_CODE_BYTE_LEN, FMT_SDAD_DDA, Revealed, TrustAnchors};

pub global VISA_FMT_SDAD_FDDA: u8 = 0x95;
pub global CARD_AUTH_RELATED_DATA_BYTE_LEN: u32 = 7;

/// Visa fDDA's card also signs these.
pub struct Transaction {
    pub amount_authorised: [u8; AMOUNT_AUTHORISED_BYTE_LEN],
    pub currency_code: [u8; CURRENCY_CODE_BYTE_LEN],
}

/// The card's data from the tap.
pub struct Card<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32> {
    pub certificates: Certificates<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    pub signed_dynamic_app_data: [u8; ICC_PUBKEY_BYTE_LEN],
    pub card_auth_related_data: [u8; CARD_AUTH_RELATED_DATA_BYTE_LEN],
}

pub fn verify<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32>(
    trust_anchors: TrustAnchors,
    challenge: Challenge,
    transaction: Transaction,
    card: Card<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    bin_membership: BinMembership,
) -> Revealed {
    let terminal_data = concat(
        concat(
            concat(challenge.nonce, transaction.amount_authorised),
            transaction.currency_code,
        ),
        card.card_auth_related_data,
    );

    card
        .certificates
        .icc_key(trust_anchors.ca_modulus, challenge.today_yymm)
        .recover_sdad(card.signed_dynamic_app_data)
        .verify([VISA_FMT_SDAD_FDDA, FMT_SDAD_DDA], terminal_data)
        .reveal(trust_anchors.bin_root, challenge, bin_membership)
}
