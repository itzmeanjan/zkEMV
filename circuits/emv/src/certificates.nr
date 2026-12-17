use crate::{
    bytes,
    card_chain::{
        CA_PUBKEY_BYTE_LEN, CA_PUBKEY_LIMB_COUNT, CaKey, ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN, IccKey,
        ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN,
    },
};

pub struct Certificates<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32> {
    pub issuer_pubkey_cert: [u8; CA_PUBKEY_BYTE_LEN],
    pub issuer_pubkey_remainder: [u8; ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN],
    pub issuer_pubkey_exponent: u8,
    pub icc_pubkey_cert: [u8; ISSUER_PUBKEY_BYTE_LEN],
    pub icc_pubkey_remainder: [u8; ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN],
    pub icc_pubkey_exponent: u8,
    pub static_data_to_authenticate: BoundedVec<u8, STATIC_DATA_MAX_BYTE_LEN>,
}

impl<let ISSUER_PUBKEY_BYTE_LEN: u32, let ISSUER_PUBKEY_REMAINDER_BYTE_LEN: u32, let ICC_PUBKEY_BYTE_LEN: u32, let ICC_PUBKEY_REMAINDER_BYTE_LEN: u32, let STATIC_DATA_MAX_BYTE_LEN: u32> Certificates<ISSUER_PUBKEY_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_BYTE_LEN, ICC_PUBKEY_BYTE_LEN, ICC_PUBKEY_REMAINDER_BYTE_LEN, STATIC_DATA_MAX_BYTE_LEN> {
    pub fn icc_key(
        self,
        ca_modulus: [Field; CA_PUBKEY_LIMB_COUNT],
        today_yymm: u32,
    ) -> IccKey<ICC_PUBKEY_BYTE_LEN> {
        std::static_assert(
            ISSUER_PUBKEY_BYTE_LEN <= CA_PUBKEY_BYTE_LEN,
            "issuer key is longer than the CA key",
        );
        std::static_assert(
            ICC_PUBKEY_BYTE_LEN <= ISSUER_PUBKEY_BYTE_LEN,
            "ICC key is longer than the issuer key",
        );

        let issuer_pubkey_remainder: [u8; ISSUER_PUBKEY_REMAINDER_BYTE_LEN] =
            remainder(self.issuer_pubkey_remainder);
        let icc_pubkey_remainder: [u8; ICC_PUBKEY_REMAINDER_BYTE_LEN] =
            remainder(self.icc_pubkey_remainder);

        CaKey::from_limbs(ca_modulus)
            .recover_data_from_issuer_pubkey_cert(self.issuer_pubkey_cert)
            .retrieve_issuer_pubkey::<ISSUER_PUBKEY_BYTE_LEN, _>(
                issuer_pubkey_remainder,
                self.issuer_pubkey_exponent,
                today_yymm,
            )
            .recover_data_from_icc_pubkey_cert(self.icc_pubkey_cert)
            .retrieve_icc_pubkey::<ICC_PUBKEY_BYTE_LEN, _, _>(
                icc_pubkey_remainder,
                self.icc_pubkey_exponent,
                self.static_data_to_authenticate,
                today_yymm,
            )
    }
}

fn remainder<let REMAINDER_BYTE_LEN: u32, let REMAINDER_MAX_BYTE_LEN: u32>(
    padded: [u8; REMAINDER_MAX_BYTE_LEN],
) -> [u8; REMAINDER_BYTE_LEN] {
    for i in REMAINDER_BYTE_LEN..REMAINDER_MAX_BYTE_LEN {
        assert_eq(padded[i], 0, "key remainder padding is not zero");
    }

    bytes::read(padded, 0)
}
