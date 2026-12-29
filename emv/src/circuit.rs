use std::fmt;

use anyhow::Context;
use noirc_abi::{Abi, AbiType};
use provekit_common::Verifier;

use crate::{
    Error, Result,
    field::{DomainSeparator, HashInput, ToBeByteArray},
    layout::{FIELD_BYTE_LEN, ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN, ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN},
};

const MAIN_PARAMETERS: [&str; 4] = ["trust_anchors", "challenge", CARD_PARAMETER, "bin_membership"];
const CARD_PARAMETER: &str = "card";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OdaMethod {
    Cda,
    Dda,
    Fdda,
}

impl OdaMethod {
    const ALL: [Self; 3] = [Self::Cda, Self::Dda, Self::Fdda];

    const fn card_type_path(self) -> &'static str {
        match self {
            Self::Cda => "cda::Card",
            Self::Dda => "dda::Card",
            Self::Fdda => "fdda::Card",
        }
    }

    const fn card_fields(self) -> &'static [&'static str] {
        match self {
            Self::Cda => &["certificates", "signed_dynamic_app_data", "transaction_data"],
            Self::Dda => &["certificates", "signed_dynamic_app_data"],
            Self::Fdda => &["certificates", "signed_dynamic_app_data", "card_auth_related_data"],
        }
    }

    fn from_card_type(card_type: CircuitType<'_>) -> Option<Self> {
        let AbiType::Struct { path, fields } = card_type.0 else {
            return None;
        };
        Self::ALL.into_iter().find(|method| {
            let field_names = fields.iter().map(|(name, _)| name.as_str());
            path == method.card_type_path() && field_names.eq(method.card_fields().iter().copied())
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CircuitParameters {
    oda_method: OdaMethod,
    ca_pubkey_byte_len: usize,
    issuer_pubkey_byte_len: usize,
    icc_pubkey_byte_len: usize,
}

impl CircuitParameters {
    pub(crate) fn from_card_signatures(oda_method: OdaMethod, issuer_pubkey_cert: &[u8], icc_pubkey_cert: &[u8], signed_dynamic_app_data: &[u8]) -> Self {
        Self {
            oda_method,
            ca_pubkey_byte_len: issuer_pubkey_cert.len(),
            issuer_pubkey_byte_len: icc_pubkey_cert.len(),
            icc_pubkey_byte_len: signed_dynamic_app_data.len(),
        }
    }

    pub(crate) fn from_circuit_abi(abi: &Abi) -> Result<Self> {
        Self::from_main_parameters(abi).ok_or_else(|| Error::UnknownCircuit(abi.parameter_names().into_iter().cloned().collect()))
    }

    fn from_main_parameters(abi: &Abi) -> Option<Self> {
        let parameter_names = abi.parameters.iter().map(|parameter| parameter.name.as_str());
        if !parameter_names.eq(MAIN_PARAMETERS) {
            return None;
        }
        let card_type = CircuitType::of_card(abi)?;
        let certificates_type = card_type.field("certificates")?;
        Some(Self {
            oda_method: OdaMethod::from_card_type(card_type)?,
            ca_pubkey_byte_len: certificates_type.field("issuer_pubkey_cert")?.array_length()?,
            issuer_pubkey_byte_len: certificates_type.field("icc_pubkey_cert")?.array_length()?,
            icc_pubkey_byte_len: card_type.field("signed_dynamic_app_data")?.array_length()?,
        })
    }

    #[must_use]
    pub const fn oda_method(self) -> OdaMethod {
        self.oda_method
    }

    #[must_use]
    pub const fn ca_pubkey_byte_len(self) -> usize {
        self.ca_pubkey_byte_len
    }

    #[must_use]
    pub const fn issuer_pubkey_byte_len(self) -> usize {
        self.issuer_pubkey_byte_len
    }

    #[must_use]
    pub const fn icc_pubkey_byte_len(self) -> usize {
        self.icc_pubkey_byte_len
    }

    pub(crate) const fn issuer_pubkey_remainder_byte_len(self) -> usize {
        self.issuer_pubkey_byte_len
            .saturating_add(ISSUER_PUBKEY_REMAINDER_MAX_BYTE_LEN)
            .saturating_sub(self.ca_pubkey_byte_len)
    }

    pub(crate) const fn icc_pubkey_remainder_byte_len(self) -> usize {
        self.icc_pubkey_byte_len
            .saturating_add(ICC_PUBKEY_REMAINDER_MAX_BYTE_LEN)
            .saturating_sub(self.issuer_pubkey_byte_len)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CircuitId([u8; FIELD_BYTE_LEN]);

impl CircuitId {
    pub(crate) fn from_verifier(verifier: &Verifier) -> anyhow::Result<Self> {
        let uncompressed = postcard::to_allocvec(verifier).context("while encoding the verifying key")?;
        let digest = HashInput::new(DomainSeparator::CIRCUIT_ID).with_length_prefixed_lanes(&uncompressed).digest();
        Ok(Self(digest.to_field().to_be_byte_array()))
    }

    pub(crate) fn split_from(bytes: &[u8]) -> anyhow::Result<(Self, &[u8])> {
        let (circuit_id, rest) = bytes.split_first_chunk().context("the circuit identifier is truncated")?;
        Ok((Self(*circuit_id), rest))
    }

    pub(crate) fn prepend_to(self, bytes: &[u8]) -> Vec<u8> {
        [&self.0, bytes].concat()
    }

    #[must_use]
    pub fn to_be_bytes(self) -> [u8; FIELD_BYTE_LEN] {
        self.0
    }
}

impl fmt::Display for CircuitId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "0x{}", const_hex::encode(self.0))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CircuitType<'abi>(&'abi AbiType);

impl<'abi> CircuitType<'abi> {
    pub(crate) fn of_card(abi: &'abi Abi) -> Option<Self> {
        abi.parameters
            .iter()
            .find(|parameter| parameter.name == CARD_PARAMETER)
            .map(|parameter| Self(&parameter.typ))
    }

    pub(crate) fn field(self, field_name: &str) -> Option<Self> {
        let AbiType::Struct { fields, .. } = self.0 else {
            return None;
        };
        fields.iter().find(|(name, _)| name == field_name).map(|(_, field_type)| Self(field_type))
    }

    pub(crate) fn bounded_vec_capacity(self) -> Option<usize> {
        self.field("storage")?.array_length()
    }

    fn array_length(self) -> Option<usize> {
        let AbiType::Array { length, .. } = self.0 else {
            return None;
        };
        usize::try_from(*length).ok()
    }
}
