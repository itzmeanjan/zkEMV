use noirc_abi::{Abi, AbiType};

use crate::{
    Error, Result,
    layout::{BITS_PER_BYTE, ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN, RID_BYTE_LEN},
};

const CA_PUBKEY_BIT_LEN: usize = 1984;
pub(crate) const CA_PUBKEY_BYTE_LEN: usize = CA_PUBKEY_BIT_LEN / BITS_PER_BYTE;
const VISA_ISSUER_PUBKEY_BIT_LEN: usize = 1408;
const VISA_ICC_PUBKEY_BIT_LEN: usize = 1024;
const MASTERCARD_ISSUER_PUBKEY_BIT_LEN: usize = 1920;
const MASTERCARD_ICC_PUBKEY_BIT_LEN: usize = 1152;

const MAIN_PARAMETERS: [&str; 4] = ["trust_anchors", "challenge", CARD_PARAMETER, "bin_membership"];
const CARD_PARAMETER: &str = "card";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    VisaFdda,
    MastercardDda,
}

impl Scheme {
    pub const ALL: [Self; 2] = [Self::VisaFdda, Self::MastercardDda];

    #[must_use]
    pub const fn rid(self) -> [u8; RID_BYTE_LEN] {
        match self {
            Self::VisaFdda => [0xA0, 0x00, 0x00, 0x00, 0x03],
            Self::MastercardDda => [0xA0, 0x00, 0x00, 0x00, 0x04],
        }
    }

    pub(crate) fn from_rid(rid: [u8; RID_BYTE_LEN]) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.rid() == rid)
    }

    pub(crate) fn check_matches_data(self, data_scheme: Self) -> Result<()> {
        if self == data_scheme {
            Ok(())
        } else {
            Err(Error::SchemeMismatch { key_scheme: self, data_scheme })
        }
    }

    const fn issuer_pubkey_bit_len(self) -> usize {
        match self {
            Self::VisaFdda => VISA_ISSUER_PUBKEY_BIT_LEN,
            Self::MastercardDda => MASTERCARD_ISSUER_PUBKEY_BIT_LEN,
        }
    }

    const fn icc_pubkey_bit_len(self) -> usize {
        match self {
            Self::VisaFdda => VISA_ICC_PUBKEY_BIT_LEN,
            Self::MastercardDda => MASTERCARD_ICC_PUBKEY_BIT_LEN,
        }
    }

    pub(crate) const fn issuer_pubkey_byte_len(self) -> usize {
        self.issuer_pubkey_bit_len() / BITS_PER_BYTE
    }

    pub(crate) const fn icc_pubkey_byte_len(self) -> usize {
        self.icc_pubkey_bit_len() / BITS_PER_BYTE
    }

    pub(crate) const fn issuer_pubkey_remainder_byte_len(self) -> usize {
        self.issuer_pubkey_byte_len()
            .saturating_add(ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN)
            .saturating_sub(CA_PUBKEY_BYTE_LEN)
    }

    pub(crate) const fn icc_pubkey_remainder_byte_len(self) -> usize {
        self.icc_pubkey_byte_len()
            .saturating_add(ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN)
            .saturating_sub(self.issuer_pubkey_byte_len())
    }

    const fn card_parameter_fields(self) -> &'static [&'static str] {
        match self {
            Self::VisaFdda => &["certificates", "signed_dynamic_app_data", "card_auth_related_data"],
            Self::MastercardDda => &["certificates", "signed_dynamic_app_data"],
        }
    }

    pub(crate) fn from_circuit_abi(abi: &Abi) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|scheme| scheme.matches_circuit_abi(abi))
            .ok_or_else(|| Error::UnknownCircuit(abi.parameter_names().into_iter().cloned().collect()))
    }

    fn matches_circuit_abi(self, abi: &Abi) -> bool {
        let card_parameter = abi.parameters.iter().find(|parameter| parameter.name == CARD_PARAMETER);
        let Some(AbiType::Struct { fields, .. }) = card_parameter.map(|parameter| &parameter.typ) else {
            return false;
        };

        let parameter_names = abi.parameters.iter().map(|parameter| parameter.name.as_str());
        let card_field_names = fields.iter().map(|(name, _)| name.as_str());

        parameter_names.eq(MAIN_PARAMETERS) && card_field_names.eq(self.card_parameter_fields().iter().copied())
    }
}
