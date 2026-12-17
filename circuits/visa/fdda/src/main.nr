mod tests;

use emv::{
    AMOUNT_AUTHORISED_BYTE_LEN, BinMembership, BITS_PER_BYTE, Certificates, Challenge, concat,
    CURRENCY_CODE_BYTE_LEN, FMT_SDAD_DDA, icc_pubkey_remainder_byte_len,
    issuer_pubkey_remainder_byte_len, Revealed, TrustAnchors,
};

global VISA_FMT_SDAD_FDDA: u8 = 0x95;
global FDDA_VERSION: u8 = 0x01;
global FDDA_VERSION_INDEX: u32 = 0;
global CARD_AUTH_RELATED_DATA_MIN_BYTE_LEN: u32 = 5;
global CARD_AUTH_RELATED_DATA_MAX_BYTE_LEN: u32 = 16;

global AMOUNT_AUTHORISED: [u8; AMOUNT_AUTHORISED_BYTE_LEN] = [0; AMOUNT_AUTHORISED_BYTE_LEN];
global CURRENCY_CODE: [u8; CURRENCY_CODE_BYTE_LEN] = [0; CURRENCY_CODE_BYTE_LEN];

global ISSUER_PUBKEY_BIT_LEN: u32 = 1408;
global ISSUER_PUBKEY_BYTE_LEN: u32 = ISSUER_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32 =
    issuer_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN);

global ICC_PUBKEY_BIT_LEN: u32 = 1024;
global ICC_PUBKEY_BYTE_LEN: u32 = ICC_PUBKEY_BIT_LEN / BITS_PER_BYTE;
global ICC_PUBKEY_REMAINDER_BYTE_LEN: u32 =
    icc_pubkey_remainder_byte_len(ISSUER_PUBKEY_BYTE_LEN, ICC_PUBKEY_BYTE_LEN);

global STATIC_DATA_MAX_BYTE_LEN: u32 = 256;

pub struct Card {
    pub certificates: Certificates<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN>,
    pub signed_dynamic_app_data: [u8; ICC_PUBKEY_BYTE_LEN],
    pub card_auth_related_data: BoundedVec<u8, CARD_AUTH_RELATED_DATA_MAX_BYTE_LEN>,
}

fn main(
    trust_anchors: pub TrustAnchors,
    challenge: pub Challenge,
    card: Card,
    bin_membership: BinMembership,
) -> pub Revealed {
    assert(
        card.card_auth_related_data.len() >= CARD_AUTH_RELATED_DATA_MIN_BYTE_LEN,
        "card authentication related data is too short",
    );
    assert_eq(
        card.card_auth_related_data.storage()[FDDA_VERSION_INDEX],
        FDDA_VERSION,
        "fDDA version must be 1",
    );

    dda::verify(
        trust_anchors,
        challenge,
        dda::Card {
            certificates: card.certificates,
            signed_dynamic_app_data: card.signed_dynamic_app_data,
        },
        [VISA_FMT_SDAD_FDDA, FMT_SDAD_DDA],
        concat(AMOUNT_AUTHORISED, CURRENCY_CODE),
        card.card_auth_related_data,
        bin_membership,
    )
}
