use noirc_abi::{Abi, AbiType};

use crate::{
    Error, Result,
    layout::{BITS_PER_BYTE, ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN, RID_BYTE_LEN},
};

/// The circuits' `CA_PUBKEY_BIT_LEN` and each one's `ISSUER_PUBKEY_BIT_LEN` and `ICC_PUBKEY_BIT_LEN`.
const CA_PUBKEY_BIT_LEN: usize = 1984;
const VISA_ISSUER_PUBKEY_BIT_LEN: usize = 1408;
const VISA_ICC_PUBKEY_BIT_LEN: usize = 1024;
const MASTERCARD_ISSUER_PUBKEY_BIT_LEN: usize = 1920;
const MASTERCARD_ICC_PUBKEY_BIT_LEN: usize = 1152;

/// Every circuit's `main` parameters, in order.
const PARAMETERS: [&str; 4] = ["trust_anchors", "challenge", CARD_PARAMETER, "bin_membership"];
const CARD_PARAMETER: &str = "card";

/// One of this repository's Noir circuit packages. Each scheme has its own key pair and fixed key widths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// Visa, fDDA. The GPO response signs the nonce, [`VISA_AMOUNT_AUTHORISED`](crate::VISA_AMOUNT_AUTHORISED),
    /// [`VISA_CURRENCY_CODE`](crate::VISA_CURRENCY_CODE) and `9F69`.
    VisaFdda,
    /// Mastercard, DDA. The INTERNAL AUTHENTICATE response signs the nonce.
    MastercardDda,
}

impl Scheme {
    /// Registered Application Provider Identifier: the first bytes of the scheme's AIDs.
    #[must_use]
    pub const fn rid(self) -> [u8; RID_BYTE_LEN] {
        match self {
            Self::VisaFdda => [0xA0, 0x00, 0x00, 0x00, 0x03],
            Self::MastercardDda => [0xA0, 0x00, 0x00, 0x00, 0x04],
        }
    }

    /// The scheme whose RID this is.
    #[must_use]
    pub fn from_rid(rid: [u8; RID_BYTE_LEN]) -> Option<Self> {
        [Self::VisaFdda, Self::MastercardDda].into_iter().find(|s| s.rid() == rid)
    }

    /// CA modulus length in bits.
    #[must_use]
    pub const fn ca_pubkey_bit_len(self) -> usize {
        CA_PUBKEY_BIT_LEN
    }

    /// Issuer modulus length in bits. Cards with another length can't be proved.
    #[must_use]
    pub const fn issuer_pubkey_bit_len(self) -> usize {
        match self {
            Self::VisaFdda => VISA_ISSUER_PUBKEY_BIT_LEN,
            Self::MastercardDda => MASTERCARD_ISSUER_PUBKEY_BIT_LEN,
        }
    }

    /// ICC modulus length in bits. Cards with another length can't be proved.
    #[must_use]
    pub const fn icc_pubkey_bit_len(self) -> usize {
        match self {
            Self::VisaFdda => VISA_ICC_PUBKEY_BIT_LEN,
            Self::MastercardDda => MASTERCARD_ICC_PUBKEY_BIT_LEN,
        }
    }

    pub(crate) const fn ca_pubkey_byte_len(self) -> usize {
        self.ca_pubkey_bit_len() / BITS_PER_BYTE
    }

    pub(crate) const fn issuer_pubkey_byte_len(self) -> usize {
        self.issuer_pubkey_bit_len() / BITS_PER_BYTE
    }

    const fn icc_pubkey_byte_len(self) -> usize {
        self.icc_pubkey_bit_len() / BITS_PER_BYTE
    }

    pub(crate) const fn issuer_pubkey_remainder_byte_len(self) -> usize {
        self.issuer_pubkey_byte_len()
            .saturating_add(ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN)
            .saturating_sub(self.ca_pubkey_byte_len())
    }

    pub(crate) const fn icc_pubkey_remainder_byte_len(self) -> usize {
        self.icc_pubkey_byte_len()
            .saturating_add(ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN)
            .saturating_sub(self.issuer_pubkey_byte_len())
    }

    /// The fields of `main`'s `card` parameter, in order: the only part of the ABI that
    /// differs between the schemes.
    const fn card_fields(self) -> &'static [&'static str] {
        match self {
            Self::VisaFdda => &["certificates", "signed_dynamic_app_data", "card_auth_related_data"],
            Self::MastercardDda => &["certificates", "signed_dynamic_app_data"],
        }
    }

    pub(crate) fn from_abi(abi: &Abi) -> Result<Self> {
        let names = abi.parameter_names();
        let card_fields: Vec<&str> = abi
            .parameters
            .iter()
            .find(|p| p.name == CARD_PARAMETER)
            .and_then(|p| match &p.typ {
                AbiType::Struct { fields, .. } => Some(fields.iter().map(|(name, _)| name.as_str()).collect()),
                AbiType::Field | AbiType::Array { .. } | AbiType::Integer { .. } | AbiType::Boolean | AbiType::Tuple { .. } | AbiType::String { .. } => None,
            })
            .unwrap_or_default();
        let parameters_match = names.iter().map(|n| n.as_str()).eq(PARAMETERS.iter().copied());
        [Self::VisaFdda, Self::MastercardDda]
            .into_iter()
            .find(|s| parameters_match && card_fields.iter().copied().eq(s.card_fields().iter().copied()))
            .ok_or_else(|| Error::UnknownCircuit(names.into_iter().cloned().collect()))
    }
}
